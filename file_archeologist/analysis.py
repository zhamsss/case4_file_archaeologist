import hashlib
import os
import re
import time
from collections import defaultdict
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
import navigation
import utils



def count_files(path: str) -> Tuple[bool, int]:
    success, items = navigation.list_directory(path)
    if not success:
        return False, 0

    total_files = 0
    for item in items:
        if item.get("hidden", False):
            continue

        if item["type"] == "file":
            total_files += 1
        elif item["type"] == "directory":
            full_path = os.path.join(path, item["name"])
            
            if not os.path.islink(full_path):
                sub_success, sub_count = count_files(full_path)
                
                if not sub_success:
                    return False, 0
                total_files += sub_count

    return True, total_files


def count_bytes(path: str) -> Tuple[bool, int]:
    success, items = navigation.list_directory(path)
    if not success:
        return False, 0

    total_bytes = 0
    for item in items:
        if item.get("hidden", False):
            continue

        full_path = os.path.join(path, item["name"])
        if os.path.islink(full_path):
            continue

        if item["type"] == "file":
            total_bytes += item.get("size", 0)
        elif item["type"] == "directory":
            sub_success, sub_bytes = count_bytes(full_path)
            if not sub_success:
                return False, 0
            total_bytes += sub_bytes

    return True, total_bytes


def analyze_windows_file_types(path: str) -> Tuple[bool, Dict[str, Dict[str, Any]]]:
    stats = {}

    def _collect(current_path: str) -> bool:
        success, items = navigation.list_directory(current_path)
        if not success:
            return False 

        for item in items:
            if item.get("hidden", False):
                continue
            full_path = os.path.join(current_path, item["name"])
            if os.path.islink(full_path):
                continue

            if item["type"] == "file":
                _, ext = os.path.splitext(item["name"].lower())
                if not ext:
                    ext = "no_extension"
                if ext not in stats:
                    stats[ext] = {"count": 0, "size": 0}

                stats[ext]["count"] += 1
                stats[ext]["size"] += item.get("size", 0)
                
            elif item["type"] == "directory":
                if not _collect(full_path):
                    return False
        return True

    is_success = _collect(path)
    if not is_success:
        return False, {}
        
    return True, stats


def get_windows_file_attributes_stats(path: str) -> Dict[str, int]:
    stats = {"hidden": 0, "system": 0, "readonly": 0}

    def _recursive_scan(current_path: str):
        success, items = navigation.list_directory(current_path)
        if not success:
            return

        for item in items:
            full_path = os.path.join(current_path, item["name"])
            
            if os.path.islink(full_path):
                continue

            if item.get("hidden", False):
                stats["hidden"] += 1
            
            if item.get("system", False):
                stats["system"] += 1
                
            if item.get("readonly", False):
                stats["readonly"] += 1

            if item["type"] == "directory":
                _recursive_scan(full_path)

    _recursive_scan(path)
    return stats


def show_windows_directory_stats(path: str) -> bool:
    print(f"\n=== АНАЛИЗ КАТАЛОГА: {path} ===")

    ok_files, f_count = count_files(path)
    ok_bytes, b_count = count_bytes(path)

    if not ok_files or not ok_bytes:
        print("Ошибка: Не удалось полностью проанализировать каталог.")
        return False

    print(f"Всего файлов: {f_count}")
    print(f"Общий вес:    {utils.format_size(b_count)}")

    ok_types, type_stats = analyze_windows_file_types(path)
    if ok_types and type_stats:
        print("\nТоп-5 расширений по размеру:")
        
        sorted_list = sorted(type_stats.items(), key=lambda x: x[1]["size"], reverse=True)
        for ext, data in sorted_list[:5]:
            size_str = utils.format_size(data["size"])
            print(f"  {ext:<12} | Файлов: {data['count']:<5} | Вес: {size_str}")
    else:
        print("\nНе удалось собрать статистику по расширениям.")

    attr_stats = get_windows_file_attributes_stats(path)
    print("\nАтрибуты файлов:")
    print(f"  Скрытые:           {attr_stats.get('hidden', 0)}")
    print(f"  Системные:         {attr_stats.get('system', 0)}")
    print(f"  Только для чтения: {attr_stats.get('readonly', 0)}")

    return True
