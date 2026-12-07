import fnmatch
import hashlib
import math
import ntpath
import os
import re
import stat
from collections import Counter
from typing import Any, Dict, List, Optional, Set, Tuple

import analysis
import navigation
import utils

CONTENT_CACHE: Dict[str, str] = {}
SMART_SEARCH_CACHE: Dict[str, List[Tuple[str, float]]] = {}
INDEX_CACHE: Dict[str, Dict[str, List[str]]] = {}

MAX_DEPTH = 15

SYNONYMS = {
    "ошибка": ["error", "exception", "сбой", "fail", "баг", "bug"],
    "пароль": ["password", "pass", "pwd", "секрет", "secret", "ключ", "key"],
    "пользователь": ["user", "admin", "админ", "аккаунт", "login"],
    "сеть": ["network", "ip", "хост", "host", "подключение"],
    "файл": ["file", "документ", "document", "лог", "log"],
}


def _win_join(base: str, name: str) -> str:
    return ntpath.join(base, name)


def _fix_long_path(path: str) -> str:
    if os.name == "nt" and len(path) >= 250 and not path.startswith("\\\\?\\"):
        abs_path = os.path.abspath(path)
        if abs_path.startswith("\\\\"):
            return "\\\\?\\UNC\\" + abs_path[2:]
        return "\\\\?\\" + abs_path
    return path


def _read_text_lines(file_path: str) -> List[str]:
    safe_path = _fix_long_path(file_path)
    try:
        with open(safe_path, "rb") as f:
            if b"\x00" in f.read(512):
                return []
    except OSError:
        return []

    for encoding in ("utf-8", "cp1251"):
        try:
            with open(safe_path, "r", encoding=encoding) as f:
                return f.readlines()
        except UnicodeDecodeError:
            continue
        except OSError:
            return []
    return []


def find_files_windows(pattern: str, path: str, case_sensitive: bool = False) -> List[str]:
    results: List[str] = []
    visited: Set[str] = set()

    ok, total_files = analysis.count_files(path)
    if ok and total_files > 0:
        print(f"Сканирование каталога (ожидается файлов: ~{total_files})...")

    def search_recursive(current_dir: str, depth: int) -> None:
        if depth > MAX_DEPTH:
            return

        norm_dir = ntpath.normcase(current_dir)
        if norm_dir in visited:
            return
        visited.add(norm_dir)

        success, items = navigation.list_directory(current_dir)
        if not success:
            return

        for item in items:
            full_path = _win_join(current_dir, item["name"])

            if os.path.islink(full_path):
                continue

            if item["type"] == "file":
                name = item["name"] if case_sensitive else item["name"].lower()
                pat = pattern if case_sensitive else pattern.lower()
                if fnmatch.fnmatchcase(name, pat):
                    results.append(full_path)
            elif item["type"] == "directory" and not item.get("hidden", False):
                search_recursive(full_path, depth + 1)

    search_recursive(path, 0)
    return results


def find_by_windows_extension(extensions: List[str], path: str) -> List[str]:
    clean_exts = set()
    for ext in extensions:
        ext = ext.strip().lower()
        if ext:
            clean_exts.add(ext if ext.startswith(".") else "." + ext)

    if not clean_exts:
        return []

    ok, stats = analysis.analyze_windows_file_types(path)
    if ok and stats:
        found_exts = {k.lower() for k in stats.keys()}
        if not (clean_exts & found_exts):
            return []

    results: List[str] = []
    visited: Set[str] = set()

    def search_recursive(current_dir: str, depth: int) -> None:
        if depth > MAX_DEPTH:
            return

        norm_dir = ntpath.normcase(current_dir)
        if norm_dir in visited:
            return
        visited.add(norm_dir)

        success, items = navigation.list_directory(current_dir)
        if not success:
            return

        for item in items:
            full_path = _win_join(current_dir, item["name"])
            if os.path.islink(full_path):
                continue

            if item["type"] == "file":
                _, file_ext = ntpath.splitext(item["name"].lower())
                if file_ext in clean_exts:
                    results.append(full_path)
            elif item["type"] == "directory" and not item.get("hidden", False):
                search_recursive(full_path, depth + 1)

    search_recursive(path, 0)
    return results


def find_large_files_windows(min_size_mb: float, path: str) -> List[Dict[str, Any]]:
    min_bytes = min_size_mb * 1024 * 1024

    ok, total_bytes = analysis.count_bytes(path)
    if ok and total_bytes < min_bytes:
        return []

    results: List[Dict[str, Any]] = []
    visited: Set[str] = set()

    def search_recursive(current_dir: str, depth: int) -> None:
        if depth > MAX_DEPTH:
            return

        norm_dir = ntpath.normcase(current_dir)
        if norm_dir in visited:
            return
        visited.add(norm_dir)

        success, items = navigation.list_directory(current_dir)
        if not success:
            return

        for item in items:
            full_path = _win_join(current_dir, item["name"])
            if os.path.islink(full_path):
                continue

            if item["type"] == "file" and item.get("size", 0) >= min_bytes:
                _, ext = ntpath.splitext(item["name"])
                results.append(
                    {
                        "path": full_path,
                        "size_bytes": item["size"],
                        "size_mb": round(item["size"] / (1024 * 1024), 2),
                        "type": ext,
                    }
                )
            elif item["type"] == "directory" and not item.get("hidden", False):
                search_recursive(full_path, depth + 1)

    search_recursive(path, 0)
    return results


def find_windows_system_files(path: str) -> List[str]:
    specials = navigation.get_windows_special_folders()
    folders_to_check = [path]

    for name in ("Windows", "System32"):
        folder = specials.get(name)
        if folder and ntpath.normcase(folder) != ntpath.normcase(path):
            folders_to_check.append(folder)

    found_files: List[str] = []
    seen_paths: Set[str] = set()

    for folder in folders_to_check:
        matches = find_by_windows_extension([".exe", ".dll", ".sys"], folder)
        for file_path in matches:
            norm = ntpath.normcase(file_path)
            if norm not in seen_paths:
                seen_paths.add(norm)
                found_files.append(file_path)

    return found_files


def recursive_content_search(
    root_path: str,
    search_pattern: str,
    file_extensions: Optional[List[str]] = None,
    content_cache: Optional[Dict[str, str]] = None,
) -> List[Tuple[str, List[int]]]:
    if content_cache is None:
        content_cache = CONTENT_CACHE

    if len(content_cache) > 200:
        content_cache.clear()

    allowed_exts = None
    if file_extensions:
        allowed_exts = {
            e.strip().lower() if e.strip().startswith(".") else "." + e.strip().lower()
            for e in file_extensions
            if e.strip()
        }

    try:
        regex = re.compile(search_pattern, re.IGNORECASE)
    except re.error:
        regex = re.compile(re.escape(search_pattern), re.IGNORECASE)

    results: List[Tuple[str, List[int]]] = []
    visited: Set[str] = set()

    def search_recursive(current_dir: str, depth: int) -> None:
        if depth > MAX_DEPTH:
            return

        norm_dir = ntpath.normcase(current_dir)
        if norm_dir in visited:
            return
        visited.add(norm_dir)

        success, items = navigation.list_directory(current_dir)
        if not success:
            return

        for item in items:
            full_path = _win_join(current_dir, item["name"])
            if os.path.islink(full_path):
                continue

            if item["type"] == "directory" and not item.get("hidden", False):
                search_recursive(full_path, depth + 1)
            elif item["type"] == "file":
                if allowed_exts:
                    _, ext = ntpath.splitext(item["name"].lower())
                    if ext not in allowed_exts:
                        continue

                if full_path in content_cache:
                    lines = content_cache[full_path].splitlines()
                else:
                    lines = _read_text_lines(full_path)
                    if lines and item.get("size", 0) <= 1024 * 1024:
                        content_cache[full_path] = "".join(lines)

                matched_lines = []
                for line_num, line in enumerate(lines, start=1):
                    if regex.search(line):
                        matched_lines.append(line_num)

                if matched_lines:
                    results.append((full_path, matched_lines))

    search_recursive(root_path, 0)
    return results


def _tokenize(text: str) -> List[str]:
    words = re.findall(r"[a-zа-яё0-9]{2,}", text.lower())
    result = []
    for word in words:
        if len(word) > 4:
            word = re.sub(r"(ами|ями|ого|его|ому|ать|ять|ить|ing|ed|es|s)$", "", word)
        result.append(word)
    return result


def smart_recursive_search(
    root_path: str,
    query: str,
    search_context: Optional[Dict[str, Any]] = None,
    relevance_threshold: float = 0.5,
) -> List[Tuple[str, float]]:
    if search_context is None:
        search_context = {}

    cache_key = f"{ntpath.normcase(root_path)}|{query}|{relevance_threshold}"
    if cache_key in SMART_SEARCH_CACHE:
        return SMART_SEARCH_CACHE[cache_key]

    text_exts = {".txt", ".log", ".md", ".py", ".json", ".xml", ".csv", ".ini"}
    norm_root = ntpath.normcase(root_path)

    if norm_root in INDEX_CACHE:
        docs_index = INDEX_CACHE[norm_root]
    else:
        docs_index = {}
        visited: Set[str] = set()

        def build_index(current_dir: str, depth: int) -> None:
            if depth > MAX_DEPTH:
                return
            norm_dir = ntpath.normcase(current_dir)
            if norm_dir in visited:
                return
            visited.add(norm_dir)

            success, items = navigation.list_directory(current_dir)
            if not success:
                return

            for item in items:
                full_path = _win_join(current_dir, item["name"])
                if os.path.islink(full_path):
                    continue

                if item["type"] == "directory" and not item.get("hidden", False):
                    build_index(full_path, depth + 1)
                elif item["type"] == "file":
                    _, ext = ntpath.splitext(item["name"].lower())
                    if ext in text_exts and item.get("size", 0) <= 1024 * 1024:
                        lines = _read_text_lines(full_path)
                        if lines:
                            full_text = item["name"] + " " + "".join(lines)
                            docs_index[full_path] = _tokenize(full_text)

        build_index(root_path, 0)
        INDEX_CACHE[norm_root] = docs_index

    if not docs_index:
        return []

    query_words = _tokenize(query)
    for old_q in search_context.get("history", [])[-2:]:
        query_words.extend(_tokenize(str(old_q)))

    expanded_words = set(query_words)
    for word in query_words:
        for key, syn_list in SYNONYMS.items():
            all_group = _tokenize(key + " " + " ".join(syn_list))
            if word in all_group:
                expanded_words.update(all_group)

    if not expanded_words:
        return []

    total_docs = len(docs_index)
    doc_freq: Counter = Counter()
    for tokens in docs_index.values():
        doc_freq.update(set(tokens))

    scored: List[Tuple[str, float]] = []
    for path, tokens in docs_index.items():
        if not tokens:
            continue
        tf_counts = Counter(tokens)
        score = 0.0

        for term in expanded_words:
            if term in tf_counts:
                tf = tf_counts[term] / len(tokens)
                idf = math.log((total_docs + 1) / (doc_freq[term] + 1)) + 1.0
                score += tf * idf

        final_score = min(1.0, score * 5.0)
        if final_score >= relevance_threshold:
            scored.append((path, round(final_score, 3)))

    scored.sort(key=lambda x: x[1], reverse=True)
    SMART_SEARCH_CACHE[cache_key] = scored
    return scored


def _get_file_sha256(file_path: str) -> str:
    hasher = hashlib.sha256()
    try:
        with open(_fix_long_path(file_path), "rb") as f:
            while chunk := f.read(65536):
                hasher.update(chunk)
        return hasher.hexdigest()
    except OSError:
        return ""


def recursive_security_scan(
    root_path: str,
    security_rules: Dict[str, Any],
    scan_context: Optional[Dict[str, Any]] = None,
) -> Dict[str, List[Dict[str, Any]]]:
    if scan_context is None:
        scan_context = {}

    report: Dict[str, List[Dict[str, Any]]] = {
        "HIGH": [],
        "MEDIUM": [],
        "LOW": [],
    }

    bad_dirs = {d.lower() for d in security_rules.get("suspicious_dirs", ["temp", "downloads", "appdata"])}
    exec_exts = {e.lower() for e in security_rules.get("exec_extensions", [".exe", ".dll", ".bat", ".ps1", ".vbs"])}
    bad_hashes = set(security_rules.get("bad_hashes", []))
    trusted_dirs = [ntpath.normcase(p) for p in security_rules.get("trusted_paths", [])]

    trust_map: Dict[str, str] = {}
    visited: Set[str] = set()

    def scan_recursive(current_dir: str, depth: int) -> None:
        if depth > MAX_DEPTH:
            return

        norm_dir = ntpath.normcase(current_dir)
        if norm_dir in visited:
            return
        visited.add(norm_dir)

        success, items = navigation.list_directory(current_dir)
        if not success:
            return

        parts = {p.lower() for p in norm_dir.split(ntpath.sep) if p}
        is_trusted = any(norm_dir.startswith(td) for td in trusted_dirs)
        is_suspicious = bool(parts & bad_dirs)

        trust_map[current_dir] = "TRUSTED" if is_trusted else ("UNTRUSTED" if is_suspicious else "NEUTRAL")

        for item in items:
            full_path = _win_join(current_dir, item["name"])
            if os.path.islink(full_path):
                continue

            if item.get("hidden", False):
                report["LOW"].append(
                    {
                        "category": "Скрытый объект",
                        "path": full_path,
                        "details": f"Обнаружен скрытый элемент ({item['type']})",
                    }
                )

            if item["type"] == "directory":
                scan_recursive(full_path, depth + 1)
            elif item["type"] == "file":
                _, ext = ntpath.splitext(item["name"].lower())

                if ext in exec_exts:
                    file_hash = _get_file_sha256(full_path)
                    if file_hash and file_hash in bad_hashes:
                        report["HIGH"].append(
                            {
                                "category": "Опасный хеш файла",
                                "path": full_path,
                                "details": f"SHA-256 совпал с базой угроз: {file_hash}",
                            }
                        )
                    elif is_suspicious and not is_trusted:
                        report["HIGH"].append(
                            {
                                "category": "Исполняемый файл в подозрительной папке",
                                "path": full_path,
                                "details": f"Файл {ext} найден в папке {current_dir}",
                            }
                        )

                    try:
                        safe_p = _fix_long_path(full_path)
                        file_stat = os.stat(safe_p)
                        is_readonly = not (file_stat.st_mode & stat.S_IWRITE)
                        if not is_readonly and os.access(safe_p, os.W_OK):
                            report["MEDIUM"].append(
                                {
                                    "category": "Слишком открытые права",
                                    "path": full_path,
                                    "details": "Исполняемый файл доступен для перезаписи",
                                }
                            )
                    except OSError:
                        pass

    scan_recursive(root_path, 0)
    scan_context["trust_map"] = trust_map
    return report


def format_windows_search_results(results: Any, search_type: str, root_path: Optional[str] = None) -> None:
    """Красивый вывод результатов поиска в терминал."""
    print(f"\n=== Результаты поиска: {search_type} ===")
    if not results:
        print("Ничего не найдено.\n")
        return

    if isinstance(results, dict):
        total = 0
        for level in ("HIGH", "MEDIUM", "LOW"):
            issues = results.get(level, [])
            if issues:
                print(f"\n[{level}] — найдено: {len(issues)}")
                for i, issue in enumerate(issues, 1):
                    print(f"  {i}. {issue['category']}: {issue['path']} ({issue['details']})")
                    total += 1
        print(f"\nИтого найдено угроз: {total}\n")
        return

    for i, item in enumerate(results, 1):
        if isinstance(item, dict):
            size_text = utils.format_size(item["size_bytes"]) if "size_bytes" in item else f"{item['size_mb']} MB"
            print(f"{i}. {item['path']} | Размер: {size_text} | Тип: {item['type']}")
        elif isinstance(item, tuple):
            path, extra = item
            if isinstance(extra, list):
                lines_preview = ", ".join(map(str, extra[:10]))
                print(f"{i}. {path} | Строки: [{lines_preview}]")
            else:
                print(f"{i}. {path} | Релевантность: {extra}")
        else:
            print(f"{i}. {item}")

    print(f"Всего найдено: {len(results)}")
    if root_path:
        attrs = analysis.get_windows_file_attributes_stats(root_path)
        if attrs:
            print(f"Статистика атрибутов в папке: {attrs}")
    print()


def search_menu_handler(current_path: str) -> bool:
    """Меню поиска для Windows."""
    print("\n--- МЕНЮ ПОИСКА ---")
    print("1. Поиск по маске имени (например: *.txt, report?.docx)")
    print("2. Поиск по расширениям (например: exe, dll, msi)")
    print("3. Поиск крупных файлов (по размеру в MB)")
    print("4. Поиск системных файлов (.exe, .dll, .sys)")
    print("5. Поиск текста внутри файлов")
    print("6. Умный поиск по смыслу (TF-IDF + синонимы)")
    print("7. Сканирование безопасности каталога")
    print("0. Назад в главное меню")

    choice = input("Выберите пункт: ").strip()

    match choice:
        case "1":
            pattern = input("Введите маску: ").strip()
            res = find_files_windows(pattern, current_path)
            format_windows_search_results(res, "По маске", current_path)
        case "2":
            raw = input("Введите расширения через запятую: ")
            res = find_by_windows_extension(raw.split(","), current_path)
            format_windows_search_results(res, "По расширениям", current_path)
        case "3":
            try:
                mb = float(input("Минимальный размер в MB: ").strip())
                res = find_large_files_windows(mb, current_path)
                format_windows_search_results(res, "Крупные файлы", current_path)
            except ValueError:
                print("Ошибка: нужно ввести число.")
        case "4":
            res = find_windows_system_files(current_path)
            format_windows_search_results(res, "Системные файлы", current_path)
        case "5":
            query = input("Что ищем в тексте: ").strip()
            exts_raw = input("Расширения через запятую (Enter — все): ").strip()
            exts = exts_raw.split(",") if exts_raw else None
            res = recursive_content_search(current_path, query, exts)
            format_windows_search_results(res, "Поиск по содержимому", current_path)
        case "6":
            query = input("Поисковый запрос: ").strip()
            res = smart_recursive_search(current_path, query, relevance_threshold=0.2)
            format_windows_search_results(res, "Умный поиск", current_path)
        case "7":
            rules = {
                "suspicious_dirs": ["temp", "downloads", "appdata"],
                "exec_extensions": [".exe", ".dll", ".bat", ".ps1"],
                "bad_hashes": [],
                "trusted_paths": [r"C:\Windows", r"C:\Program Files"],
            }
            res = recursive_security_scan(current_path, rules)
            format_windows_search_results(res, "Проверка безопасности", current_path)
        case "0":
            return False
        case _:
            print("Неверный выбор.")

    return True