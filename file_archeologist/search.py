import fnmatch
import os
from typing import Any, Dict, List
import analysis
import navigation
import utils


def find_files_windows(
    pattern: str, path: str, case_sensitive: bool = False
) -> List[str]:
    valid, _ = utils.validate_windows_path(path)
    if not valid:
        return []

    ok, total_files = analysis.count_files(path)
    results: List[str] = []

    if case_sensitive:
        search_pattern = pattern
    else:
        search_pattern = pattern.lower()

    def search_dir(current_path: str) -> int:
        success, items = navigation.list_directory(current_path)
        if not success:
            return 0

        count = 0
        for item in items:
            if item["hidden"] and item["type"] == "directory":
                continue

            full_path = os.path.join(current_path, item["name"])
            if os.path.islink(full_path):
                continue

            if item["type"] == "file":
                count += 1
                if case_sensitive:
                    name = item["name"]
                else:
                    name = item["name"].lower()

                if fnmatch.fnmatch(name, search_pattern):
                    results.append(full_path)

            elif item["type"] == "directory":
                count += search_dir(full_path)

        return count

    processed = search_dir(path)

    if ok and total_files > 0:
        print(f"Проверено файлов: {processed} из {total_files}")

    return results


def find_by_windows_extension(extensions: List[str], path: str) -> List[str]:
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
        found_in_stats = False
        for ext in norm_exts:
            if ext in type_stats:
                found_in_stats = True
                break
        if not found_in_stats:
            return []

    results: List[str] = []

    def search_dir(current_path: str) -> None:
        success, items = navigation.list_directory(current_path)
        if not success:
            return

        for item in items:
            if item["hidden"] and item["type"] == "directory":
                continue

            full_path = os.path.join(current_path, item["name"])
            if os.path.islink(full_path):
                continue

            if item["type"] == "file":
                _, file_ext = os.path.splitext(item["name"].lower())
                if file_ext in norm_exts:
                    results.append(full_path)

            elif item["type"] == "directory":
                search_dir(full_path)

    search_dir(path)
    return results


def find_large_files_windows(
    min_size_mb: float, path: str
) -> List[Dict[str, Any]]:
    valid, _ = utils.validate_windows_path(path)
    if not valid or min_size_mb < 0:
        return []

    min_bytes = min_size_mb * 1024 * 1024
    ok, total_bytes = analysis.count_bytes(path)
    if ok and total_bytes < min_bytes:
        return []

    results: List[Dict[str, Any]] = []

    def search_dir(current_path: str) -> None:
        success, items = navigation.list_directory(current_path)
        if not success:
            return

        for item in items:
            if item["hidden"] and item["type"] == "directory":
                continue

            full_path = os.path.join(current_path, item["name"])
            if os.path.islink(full_path):
                continue

            if item["type"] == "file" and item["size"] >= min_bytes:
                _, ext = os.path.splitext(item["name"])
                if not ext:
                    ext = "no_extension"

                results.append({
                    "path": full_path,
                    "size_bytes": item["size"],
                    "size_mb": round(item["size"] / (1024 * 1024), 2),
                    "type": ext,
                })

            elif item["type"] == "directory":
                search_dir(full_path)

    search_dir(path)
    return results


def find_windows_system_files(path: str) -> List[str]:
    special_folders = navigation.get_windows_special_folders()
    win_dir = special_folders.get("Windows", "C:\\Windows")

    results: List[str] = []
    if os.path.exists(win_dir):
        results.extend(find_by_windows_extension([".exe", ".dll", ".sys"], win_dir))

    if os.path.abspath(path).lower() != os.path.abspath(win_dir).lower():
        results.extend(find_by_windows_extension([".exe", ".dll", ".sys"], path))

    return results


def format_windows_search_results(results: List[Any], search_type: str) -> None:
    print(f"\n--- Результаты поиска ({search_type}) ---")
    if not results:
        print("Ничего не найдено.")
        return

    for i, item in enumerate(results, 1):
        if isinstance(item, dict):
            size_str = utils.format_size(item["size_bytes"])
            print(f"{i}. {item['path']} | Размер: {size_str} ({item['size_mb']} MB) | Тип: {item['type']}")
        else:
            parent_dir = utils.get_parent_path(item)
            stats = analysis.get_windows_file_attributes_stats(parent_dir)
            print(f"{i}. {item} (скрытых: {stats['hidden']}, системных: {stats['system']})")

    print(f"Всего найдено: {len(results)}\n")


def search_menu_handler(current_path: str) -> bool:
    print("\n=== ПОДСИСТЕМА ПОИСКА ===")
    print("1. Поиск по маске (например: *report*?.txt)")
    print("2. Поиск по расширениям (например: exe, dll)")
    print("3. Поиск крупных файлов (в MB)")
    print("4. Поиск системных файлов (.exe, .dll, .sys)")
    print("0. Назад")

    choice = input("Выберите пункт: ").strip()

    match choice:
        case "1":
            pattern = input("Введите маску: ").strip()
            ans = input("Учитывать регистр? (y/n): ").strip().lower()
            case_flag = ans == "y"
            res = find_files_windows(pattern, current_path, case_flag)
            format_windows_search_results(res, "По маске")

        case "2":
            raw = input("Введите расширения через запятую: ")
            exts = []
            for x in raw.split(","):
                if x.strip():
                    exts.append(x.strip())
            res = find_by_windows_extension(exts, current_path)
            format_windows_search_results(res, "По расширениям")

        case "3":
            try:
                size = float(input("Минимальный размер в MB: ").strip())
                res = find_large_files_windows(size, current_path)
                format_windows_search_results(res, "Крупные файлы")
            except ValueError:
                print("Ошибка: введите число.")

        case "4":
            res = find_windows_system_files(current_path)
            format_windows_search_results(res, "Системные файлы")

        case "0":
            return False

        case _:
            print("Неверный выбор.")

    return True