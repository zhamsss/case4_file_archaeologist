import datetime
import os
import string
from typing import Any, Dict, Generator, List, Optional, Set, Tuple
import utils
import stat
from fnmatch import fnmatchcase

PathString = str

SYSTEM_DIRS = {
    "$recycle.bin",
    "system volume information",
    "windows",
    "programdata",
    "recovery",
    "perflogs",
    "msocache",
}


def _is_windows_system_entry(path: str) -> bool:
    try:
        info = os.lstat(path)
        attributes = getattr(info, "st_file_attributes", 0)

        if attributes & stat.FILE_ATTRIBUTE_SYSTEM:
            return True

    except OSError:
        return False

    parent = os.path.dirname(path)
    name = os.path.basename(path).lower()

    return (
        os.path.isdir(path)
        and os.path.dirname(parent) == parent
        and name in SYSTEM_DIRS
    )

def _match_pattern(name: str, pattern: str) -> bool:
    return fnmatchcase(name.lower(), pattern.lower())

def _is_reparse_point(path: str) -> bool:
    try:
        attributes = getattr(os.lstat(path), "st_file_attributes", 0)
        return os.path.islink(path) or bool(
            attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
        )
    except OSError:
        return True

def get_current_drive() -> str:
    drive, _ = os.path.splitdrive(os.getcwd())
    return drive if drive else "C:"


def list_available_drives() -> List[str]:
    drives = []
    if utils.is_windows_os():
        import ctypes

        bitmask = ctypes.windll.kernel32.GetLogicalDrives()
        for letter in string.ascii_uppercase:
            if bitmask & 1:
                drives.append(f"{letter}:")
            bitmask >>= 1
    else:
        drives = [get_current_drive()]
    return drives


def list_directory(path: str) -> Tuple[bool, List[Dict[str, Any]]]:
    valid, _ = utils.validate_windows_path(path)
    if not valid or not os.path.isdir(path):
        return False, []

    elements = utils.safe_windows_listdir(path)
    if not elements:
        try:
            elements = os.listdir(path)
        except OSError:
            return False, []
    result = []

    for name in elements:
        full_path = os.path.join(path, name)
        is_dir = os.path.isdir(full_path)

        try:
            stat_info = os.stat(full_path)
            attributes = getattr(stat_info, "st_file_attributes", 0)
            size = 0 if is_dir else stat_info.st_size
            mod_time = datetime.datetime.fromtimestamp(stat_info.st_mtime)
            modified_str = mod_time.strftime("%Y-%m-%d")
        except OSError:
            size = 0
            modified_str = "unknown"
            attributes = 0

        result.append(
            {
                "name": name,
                "type": "directory" if is_dir else "file",
                "size": size,
                "modified": modified_str,
                "hidden": utils.is_hidden_windows_file(full_path),
                "system": bool(attributes & stat.FILE_ATTRIBUTE_SYSTEM),
                "readonly": bool(attributes & stat.FILE_ATTRIBUTE_READONLY),
            }
        )

    return True, result


def format_directory_output(items: List[Dict[str, Any]]) -> None:
    if not items:
        print("Каталог пуст или недоступен.")
        return

    fmt = "{:<40} | {:<10} | {:<12} | {:<12} | {:<8} | {:<10}"
    print(fmt.format("Имя", "Тип", "Размер", "Изменен", "Скрытый", "Системный"))
    print("-" * 103)

    for item in items:
        size_str = (
            utils.format_size(item["size"])
            if item["type"] == "file"
            else "<DIR>"
        )
        hidden_str = "Да" if item["hidden"] else "Нет"
        system_str = "Да" if item.get("system", False) else "Нет"
        print(
            fmt.format(
                item["name"][:38],
                item["type"],
                size_str,
                item["modified"],
                hidden_str,
                system_str,
            )
        )


def move_up(current_path: str) -> str:
    parent = utils.get_parent_path(current_path)
    valid, _ = utils.validate_windows_path(parent)
    return parent if valid else current_path


def move_down(current_path: str, target_dir: str) -> Tuple[bool, str]:
    if ":" in target_dir:
        new_path = target_dir
        if len(new_path) == 2 and new_path.endswith(":"):
            new_path += "\\"
    else:
        new_path = os.path.join(current_path, target_dir)

    valid, _ = utils.validate_windows_path(new_path)
    if valid and os.path.isdir(new_path):
        return True, os.path.abspath(new_path)
    return False, current_path


def get_windows_special_folders() -> Dict[str, str]:
    user_profile = os.environ.get("USERPROFILE", "C:\\")
    return {
        "Desktop": os.path.join(user_profile, "Desktop"),
        "Documents": os.path.join(user_profile, "Documents"),
        "Downloads": os.path.join(user_profile, "Downloads"),
        "Windows": os.environ.get("SystemRoot", "C:\\Windows"),
        "Program Files": os.environ.get("ProgramFiles", "C:\\Program Files"),
    }


def build_windows_tree_recursive(
    path: PathString, depth: int = 0, max_depth: int = 5
) -> Dict[str, Any]:
    valid, _ = utils.validate_windows_path(path)
    abs_path = os.path.abspath(path)
    node_name = os.path.basename(abs_path) or abs_path

    if not valid or not os.path.exists(abs_path):
        return {}

    if not os.path.isdir(abs_path):
        return {"name": node_name, "type": "file"}

    tree: Dict[str, Any] = {
        "name": node_name,
        "type": "directory",
        "children": [],
    }

    if depth >= max_depth:
        return tree

    elements = utils.safe_windows_listdir(abs_path)
    for name in elements:
        full_path = os.path.join(abs_path, name)

        if _is_reparse_point(full_path):
            continue
            
        if os.path.isdir(full_path):
            if _is_windows_system_entry(full_path):
                continue
            child_node = build_windows_tree_recursive(
                full_path, depth=depth + 1, max_depth=max_depth
            )
            if child_node:
                tree["children"].append(child_node)
        else:
            tree["children"].append({"name": name, "type": "file"})

    return tree


def _navigate_history(
    history: List[str],
) -> Generator[Tuple[str, List[str]], Optional[str], None]:
    index = len(history) - 1

    while True:
        command = yield history[index], list(history)

        if command == "back":
            index = max(0, index - 1)
        elif command == "forward":
            index = min(len(history) - 1, index + 1)
        else:
            return


def recursive_path_explorer(
    start_path: str,
    history: Optional[List[str]] = None,
    max_depth: int = 100,
) -> Generator[Tuple[str, List[str]], Optional[str], None]:
    if history is None:
        history = []

    valid, _ = utils.validate_windows_path(start_path)
    if not valid or not os.path.isdir(start_path):
        return

    abs_path = os.path.abspath(start_path)

    if os.path.normcase(abs_path) in map(os.path.normcase, history):
        return

    history.append(abs_path)
    yield from _navigate_history(history)
    if max_depth <= 0:
        return
    elements = utils.safe_windows_listdir(abs_path)
    for name in elements:
        full_path = os.path.join(abs_path, name)
        if _is_reparse_point(full_path):
            continue
        if os.path.isdir(full_path):
            if _is_windows_system_entry(full_path):
                continue

            previous_length = len(history)

            yield from recursive_path_explorer(
                full_path, history, max_depth=max_depth - 1
            )

            if len(history) > previous_length:
                history.append(abs_path)
                yield from _navigate_history(history)


def analyze_windows_structure_recursive(
    path: str,
    pattern: str = "*",
    level: int = 0,
    max_depth: int = 5,
    visited: Optional[Set[str]] = None,
) -> List[Tuple[int, str, str]]:
    if visited is None:
        visited = set()

    results: List[Tuple[int, str, str]] = []

    valid, _ = utils.validate_windows_path(path)
    if not valid:
        return results

    abs_path = os.path.abspath(path)

    if not os.path.exists(abs_path):
        return results

    name = os.path.basename(abs_path) or abs_path
    is_dir = os.path.isdir(abs_path)

    # Protection against revisiting directories.
    if is_dir and not _is_reparse_point(abs_path):
        normalized_path = os.path.normcase(os.path.realpath(abs_path))

        if normalized_path in visited:
            return results

        visited.add(normalized_path)

    if _is_windows_system_entry(abs_path):
        item_type = "SYSTEM"
    elif utils.is_hidden_windows_file(abs_path):
        item_type = "HIDDEN"
    elif is_dir:
        item_type = "DIR"
    else:
        item_type = "FILE"

    if level == 0 or _match_pattern(name, pattern):
        results.append((level, item_type, abs_path))

    # We limit the depth of the recursive traversal.
    if is_dir and level < max_depth and not _is_reparse_point(abs_path):
        elements = utils.safe_windows_listdir(abs_path)

        for child_name in elements:
            child_path = os.path.join(abs_path, child_name)

            results.extend(
                analyze_windows_structure_recursive(
                    child_path,
                    pattern=pattern,
                    level=level + 1,
                    max_depth=max_depth,
                    visited=visited,
                )
            )

    return results
