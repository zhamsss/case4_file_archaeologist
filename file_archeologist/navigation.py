import datetime
import os
import stat
import string
from typing import Any, Dict, List, Tuple

import utils


def get_current_drive() -> str:
    # Get the drive from the current working directory.
    drive, _ = os.path.splitdrive(os.getcwd())
    if drive:
        return drive
    return "C:"


def list_available_drives() -> List[str]:
    # Get the list of Windows logical drives.
    if not utils.is_windows_os():
        return [get_current_drive()]

    import ctypes

    drives = []
    bitmask = ctypes.windll.kernel32.GetLogicalDrives()
    for letter in string.ascii_uppercase:
        # The lowest bit is 1 if the drive exists.
        if bitmask % 2 == 1:
            drives.append(letter + ":")
        bitmask = bitmask // 2
    return drives


def list_directory(path: str) -> Tuple[bool, List[Dict[str, Any]]]:
    # Check the path and read the directory contents.
    valid, _ = utils.validate_windows_path(path) # TRUE/ FALSE
    if not valid or not os.path.isdir(path):
        return False, []

    elements = utils.safe_windows_listdir(path) # Get directory contents
    if not elements:
        # Distinguish an empty directory from an access error.
        try:
            elements = os.listdir(path)
        except OSError:
            return False, []

    result = []
    for name in elements:
        full_path = os.path.join(path, name) # all path
        is_dir = os.path.isdir(full_path) # directory or not

        if is_dir:
            item_type = "directory"
        else:
            item_type = "file"

        try:   # Try to get file information
            stat_info = os.stat(full_path) # all information abaut full_path
            attributes = getattr(stat_info, "st_file_attributes", 0)

            if is_dir:
                size = 0
            else:
                size = stat_info.st_size

            mod_time = datetime.datetime.fromtimestamp(stat_info.st_mtime)
            modified_str = mod_time.strftime("%Y-%m-%d")
        except OSError:
            size = 0
            modified_str = "unknown"
            attributes = 0

        # Check the system and read-only file attributes.
        system = bool(attributes & stat.FILE_ATTRIBUTE_SYSTEM)
        readonly = bool(attributes & stat.FILE_ATTRIBUTE_READONLY)

        item = {
            "name": name,
            "type": item_type,
            "size": size,
            "modified": modified_str,
            "hidden": utils.is_hidden_windows_file(full_path),
            "system": system,
            "readonly": readonly,
        }
        result.append(item)

    return True, result


def format_directory_output(items: List[Dict[str, Any]]) -> None:
    # Display the directory contents as a table.
    if not items:
        print("Каталог пуст или недоступен.")
        return

    fmt = "{:<40} | {:<10} | {:<12} | {:<12} | {:<8} | {:<10}"
    print(fmt.format("Имя", "Тип", "Размер", "Изменен", "Скрытый", "Системный"))
    print("-" * 103)

    for item in items:
        if item["type"] == "file":
            size_str = utils.format_size(item["size"])
        else:
            size_str = "<DIR>"

        if item["hidden"]:
            hidden_str = "Да"
        else:
            hidden_str = "Нет"

        if item.get("system", False):
            system_str = "Да"
        else:
            system_str = "Нет"

        row = fmt.format(
            item["name"][:38], item["type"], size_str,
            item["modified"], hidden_str, system_str
        )
        print(row)


def move_up(current_path: str) -> str:
    # Move to the parent directory.
    parent = utils.get_parent_path(current_path)
    valid, _ = utils.validate_windows_path(parent)
    if valid:
        return parent
    return current_path


def move_down(current_path: str, target_dir: str) -> Tuple[bool, str]:
    # Build the path to the target directory or drive.
    if ":" in target_dir:
        new_path = target_dir
        if len(new_path) == 2 and new_path.endswith(":"): # Check for a bare drive letter
            new_path += "\\"
    else:
        new_path = os.path.join(current_path, target_dir) # Build the target path

    valid, _ = utils.validate_windows_path(new_path)
    if valid and os.path.isdir(new_path):
        return True, os.path.abspath(new_path)
    return False, current_path


def get_windows_special_folders() -> Dict[str, str]:
    # Get the default paths to special Windows folders.
    user_profile = os.environ.get("USERPROFILE", "C:\\")
    return {
        "Desktop": os.path.join(user_profile, "Desktop"),
        "Documents": os.path.join(user_profile, "Documents"),
        "Downloads": os.path.join(user_profile, "Downloads"),
        "Windows": os.environ.get("SystemRoot", "C:\\Windows"),
        "Program Files": os.environ.get("ProgramFiles", "C:\\Program Files"),
    }
