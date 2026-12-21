import fnmatch
import os
from typing import Any, Dict, List
import analysis
import navigation
import utils


def find_win_files(
    pattern: str, path: str, case_sensitive: bool = False
) -> List[str]:
    valid, _ = utils.validate_windows_path(path)
    if not valid:
        return []

    ok, total_files = analysis.count_files(path)
    res: List[str] = []

    if case_sensitive:
        srch_ptn = pattern
    else:
        srch_ptn = pattern.lower()

    def srch_dir(curr_path: str) -> int:
        success, items = navigation.list_directory(curr_path)
        if not success:
            return 0

        cnt = 0
        for item in items:
            if item["hidden"] and item["type"] == "directory":
                continue

            full_path = os.path.join(curr_path, item["name"])
            if os.path.islink(full_path):
                continue

            if item["type"] == "file":
                cnt += 1
                if case_sensitive:
                    name = item["name"]
                else:
                    name = item["name"].lower()

                if fnmatch.fnmatch(name, srch_ptn):
                    res.append(full_path)

            elif item["type"] == "directory":
                cnt += srch_dir(full_path)

        return cnt

    proc_cnt = srch_dir(path)

    if ok and total_files > 0:
        print(f"Проверено файлов: {proc_cnt} из {total_files}")

    return res


def find_win_ext_files(extensions: List[str], path: str) -> List[str]:
    valid, _ = utils.validate_windows_path(path)
    if not valid or not extensions:
        return []

    norm_exts: List[str] = []
    for ext in extensions:
        ext = ext.strip().lower()
        if not ext:
            continue
        if not ext.startswith("."):
            ext = "." + ext
        norm_exts.append(ext)

    ok, type_stats = analysis.analyze_windows_file_types(path)
    if ok:
        has_ext = False
        for ext in norm_exts:
            if ext in type_stats:
                has_ext = True
                break
        if not has_ext:
            return []

    res: List[str] = []

    def srch_dir(curr_path: str) -> None:
        success, items = navigation.list_directory(curr_path)
        if not success:
            return

        for item in items:
            if item["hidden"] and item["type"] == "directory":
                continue

            full_path = os.path.join(curr_path, item["name"])
            if os.path.islink(full_path):
                continue

            if item["type"] == "file":
                _, file_ext = os.path.splitext(item["name"].lower())
                if file_ext in norm_exts:
                    res.append(full_path)

            elif item["type"] == "directory":
                srch_dir(full_path)

    srch_dir(path)
    return res


def find_large_win_files(
    min_size_mb: float, path: str
) -> List[Dict[str, Any]]:
    valid, _ = utils.validate_windows_path(path)
    if not valid or min_size_mb < 0:
        return []

    min_bytes = min_size_mb * 1024 * 1024
    ok, total_bytes = analysis.count_bytes(path)
    if ok and total_bytes < min_bytes:
        return []

    res: List[Dict[str, Any]] = []

    def srch_dir(curr_path: str) -> None:
        success, items = navigation.list_directory(curr_path)
        if not success:
            return

        for item in items:
            if item["hidden"] and item["type"] == "directory":
                continue

            full_path = os.path.join(curr_path, item["name"])
            if os.path.islink(full_path):
                continue

            if item["type"] == "file" and item["size"] >= min_bytes:
                _, ext = os.path.splitext(item["name"])
                if not ext:
                    ext = "no_extension"

                res.append({
                    "path": full_path,
                    "size_bytes": item["size"],
                    "size_mb": round(item["size"] / (1024 * 1024), 2),
                    "type": ext,
                })

            elif item["type"] == "directory":
                srch_dir(full_path)

    srch_dir(path)
    return res


def find_win_sys_files(path: str) -> List[str]:
    spec_dirs = navigation.get_windows_special_folders()
    win_dir = spec_dirs.get("Windows", "C:\\Windows")

    res: List[str] = []
    if os.path.exists(win_dir):
        res.extend(find_win_ext_files([".exe", ".dll", ".sys"], win_dir))

    if os.path.abspath(path).lower() != os.path.abspath(win_dir).lower():
        res.extend(find_win_ext_files([".exe", ".dll", ".sys"], path))

    return res


def fmt_win_search_res(res: List[Any], srch_type: str) -> None:
    print(f"\n--- Результаты поиска ({srch_type}) ---")
    if not res:
        print("Ничего не найдено.")
        return

    for i, item in enumerate(res, 1):
        if isinstance(item, dict):
            size_str = utils.format_size(item["size_bytes"])
            print(f"{i}. {item['path']} | Размер: {size_str} ({item['size_mb']} MB) | Тип: {item['type']}")
        else:
            parent_dir = utils.get_parent_path(item)
            stats = analysis.get_windows_file_attributes_stats(parent_dir)
            print(f"{i}. {item} (скрытых: {stats['hidden']}, системных: {stats['system']})")

    print(f"Всего найдено: {len(res)}\n")


def search_menu_hndlr(curr_path: str) -> bool:
    print("\n=== ПОДСИСТЕМА ПОИСКА ===")
    print("1. Поиск по маске (например: *report*?.txt)")
    print("2. Поиск по расширениям (например: exe, dll)")
    print("3. Поиск крупных файлов (в MB)")
    print("4. Поиск системных файлов (.exe, .dll, .sys)")
    print("0. Назад")

    choice = input("Выберите пункт: ").strip()

    match choice:
        case "1":
            ptn = input("Введите маску: ").strip()
            ans = input("Учитывать регистр? (y/n): ").strip().lower()
            case_flag = ans == "y"
            res = find_win_files(ptn, curr_path, case_flag)
            fmt_win_search_res(res, "По маске")

        case "2":
            raw = input("Введите расширения через запятую: ")
            exts = []
            for x in raw.split(","):
                if x.strip():
                    exts.append(x.strip())
            res = find_win_ext_files(exts, curr_path)
            fmt_win_search_res(res, "По расширениям")

        case "3":
            try:
                size = float(input("Минимальный размер в MB: ").strip())
                res = find_large_win_files(size, curr_path)
                fmt_win_search_res(res, "Крупные файлы")
            except ValueError:
                print("Ошибка: введите число.")

        case "4":
            res = find_win_sys_files(curr_path)
            fmt_win_search_res(res, "Системные файлы")

        case "0":
            return False

        case _:
            print("Неверный выбор.")

    return True