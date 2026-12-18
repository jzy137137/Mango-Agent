"""Offline, name-based CVE cross-check for completed Mango Agent batches.

This is a novelty hint only: a name match does not establish that a CVE affects
the analyzed firmware, and a missing match does not establish novelty.
"""
from __future__ import annotations

import json
import gzip
import os
import re
import sqlite3
import uuid
from urllib.parse import quote
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DB = ROOT / "data" / "nvd.sqlite3"
TOKEN_RE = re.compile(r"[A-Za-z0-9_.$-]+")
GENERIC_SYMBOLS = {"system", "popen", "doSystemCmd", "doSystem", "csteSystem",
                   "twsystem", "execve", "strcpy", "strncpy", "strcat", "strncat",
                   "sprintf", "snprintf", "vsprintf", "vsnprintf", "sscanf", "scanf",
                   "gets", "memcpy", "memmove"}
COMMON_NAME_KEYWORDS = {"exit", "telnet", "ate", "adduser", "deleteuser", "getproduct"}


def _tokens(text):
    return {token.casefold().strip(".$-") for token in TOKEN_RE.findall(text)} - {""}


def _descriptions(record):
    """Yield (CVE ID, description) from NVD 2.0, legacy NVD, or CVE JSON."""
    def text_list(values):
        return " ".join(str(x.get("value", "")) for x in (values or [])
                        if isinstance(x, dict) and x.get("value"))

    if isinstance(record.get("vulnerabilities"), list):
        for item in record["vulnerabilities"]:
            cve = item.get("cve", {})
            desc = text_list(cve.get("descriptions"))
            if cve.get("id") and desc:
                yield cve["id"], desc
    if isinstance(record.get("CVE_Items"), list):
        for item in record["CVE_Items"]:
            cve = item.get("cve", {})
            meta = cve.get("CVE_data_meta", {})
            desc = " ".join(x.get("value", "") for x in
                            cve.get("description", {}).get("description_data", []))
            if meta.get("ID") and desc:
                yield meta["ID"], desc
    # CVE List 5.x per-record JSON.
    meta = record.get("cveMetadata", {})
    cna = record.get("containers", {}).get("cna", {})
    desc = text_list(cna.get("descriptions"))
    if meta.get("cveId") and desc:
        yield meta["cveId"], desc


def _records(path):
    if path.suffix.lower() == ".zip":
        with zipfile.ZipFile(path) as archive:
            for name in archive.namelist():
                if name.lower().endswith(".json"):
                    with archive.open(name) as stream:
                        import io
                        yield from _stream_nvd(io.TextIOWrapper(stream, encoding="utf-8"))
    elif path.name.lower().endswith(".json.gz") or path.suffix.lower() == ".gz":
        with gzip.open(path, "rt", encoding="utf-8") as stream:
            yield from _stream_nvd(stream)
    elif path.suffix.lower() == ".json":
        with path.open(encoding="utf-8") as stream:
            yield from _stream_nvd(stream)


def _stream_nvd(stream):
    """Stream one CVE record at a time from NVD JSON 2.0 or legacy feeds."""
    decoder = json.JSONDecoder()
    buffer = ""
    eof = False

    def refill():
        nonlocal buffer, eof
        chunk = stream.read(1024 * 1024)
        if chunk:
            buffer += chunk
        else:
            eof = True

    refill()
    # Find the feed's top-level record array without loading the whole year feed.
    while True:
        key = '"vulnerabilities"'
        pos = buffer.find(key)
        if pos >= 0:
            pos += len(key)
            while True:
                while pos < len(buffer) and buffer[pos].isspace():
                    pos += 1
                if pos < len(buffer):
                    break
                if eof:
                    raise ValueError("Truncated NVD feed before vulnerabilities array")
                refill()
            if buffer[pos] != ":":
                raise ValueError("Malformed NVD vulnerabilities field")
            pos += 1
            while True:
                while pos < len(buffer) and (buffer[pos].isspace() or buffer[pos] == ":"):
                    pos += 1
                if pos < len(buffer):
                    break
                if eof:
                    raise ValueError("Truncated NVD feed before vulnerabilities array")
                refill()
            if buffer[pos] == "[":
                break
            raise ValueError("NVD vulnerabilities field is not an array")
        if eof:
            # Accept a single CVE List 5.x record as a JSON file too.
            try:
                obj = json.loads(buffer)
            except json.JSONDecodeError as exc:
                raise ValueError("No NVD vulnerabilities array found in JSON") from exc
            yield from _descriptions(obj)
            return
        # Keep a short overlap in case the key crosses a chunk boundary.
        buffer = buffer[-64:]
        refill()

    pos += 1  # past '['
    while True:
        while True:
            while pos < len(buffer) and (buffer[pos].isspace() or buffer[pos] == ","):
                pos += 1
            if pos < len(buffer):
                break
            if eof:
                raise ValueError("Truncated NVD vulnerabilities array")
            buffer = ""
            pos = 0
            refill()
        if buffer[pos] == "]":
            return
        try:
            item, end = decoder.raw_decode(buffer, pos)
        except json.JSONDecodeError:
            if eof:
                raise ValueError("Truncated CVE record in NVD feed")
            # Discard consumed prefix while retaining this unfinished record.
            if pos:
                buffer = buffer[pos:]
                pos = 0
            refill()
            continue
        yield from _descriptions({"vulnerabilities": [item]})
        pos = end
        # Bound retained memory to the current record plus the next read chunk.
        if pos > 1024 * 1024:
            buffer = buffer[pos:]
            pos = 0


def build_index(source: Path, database: Path):
    files = [source] if source.is_file() else sorted(
        p for p in source.rglob("*")
        if p.suffix.lower() in {".json", ".zip", ".gz"})
    if not files:
        raise ValueError(f"No NVD/CVE JSON, JSON.GZ, or ZIP files found under {source}")
    database.parent.mkdir(parents=True, exist_ok=True)
    staging = database.with_name(database.name + ".building-" + uuid.uuid4().hex)
    con = sqlite3.connect(staging)
    try:
        con.execute("PRAGMA journal_mode=DELETE")
        con.execute("CREATE TABLE cves (cve_id TEXT PRIMARY KEY, description TEXT NOT NULL)")
        con.execute("CREATE TABLE terms (term TEXT NOT NULL, cve_id TEXT NOT NULL, "
                     "PRIMARY KEY(term,cve_id)) WITHOUT ROWID")
        count = 0
        for index, file in enumerate(files, 1):
            print(f"[{index}/{len(files)}] 导入 {file.name} …", flush=True)
            file_count = 0
            for cve_id, description in _records(file):
                con.execute("INSERT OR REPLACE INTO cves VALUES (?,?)", (cve_id, description))
                terms = _tokens(description)
                con.executemany("INSERT OR IGNORE INTO terms VALUES (?,?)",
                                ((t, cve_id) for t in terms if len(t) > 2))
                count += 1
                file_count += 1
            con.commit()
            print(f"    完成：{file_count} 条，本次累计 {count} 条", flush=True)
        con.execute("CREATE INDEX terms_by_cve ON terms(cve_id)")
        con.commit()
        con.close()
        os.replace(staging, database)
        return count
    finally:
        try:
            con.close()
        except Exception:
            pass
        for suffix in ("", "-journal", "-wal", "-shm"):
            leftover = Path(str(staging) + suffix)
            if leftover.exists():
                leftover.unlink()


def _route_keyword(uri):
    tail = str(uri or '').rstrip('/').rsplit('/', 1)[-1]
    return tail.rsplit('.', 1)[0] if tail else ''


def _description_contains_full_keyword(keyword, description):
    """Require the complete identifier in the description, not a partial token hit."""
    if not keyword:
        return False
    return bool(re.search(r'(?<![A-Za-z0-9_])' + re.escape(str(keyword)) +
                         r'(?![A-Za-z0-9_])', str(description or ''), re.I))


def _context_matches(description, model=None, version=None):
    text = str(description or '').casefold()
    model_ok = not model or str(model).casefold() in text
    version_text = str(version or '').casefold().replace('v', '')
    version_ok = not version or version_text in text or str(version).casefold() in text
    return model_ok, version_ok


def _candidate_rows(batch_dir: Path, batch: dict):
    batch_endpoints = batch.get('endpoint_mappings', [])
    for candidate in batch.get("candidates", []):
        name = (candidate.get("function") or {}).get("name", "").strip()
        routes = set()
        address = (candidate.get('function') or {}).get('address')
        for endpoint in batch_endpoints:
            if (endpoint.get('mapping_status') == 'found' and
                    (str(endpoint.get('handler_address', '')).lower() == str(address or '').lower()
                     or endpoint.get('handler') == name)):
                route = _route_keyword(endpoint.get('endpoint') or endpoint.get('uri'))
                if route:
                    routes.add(route)
        report_path = batch_dir / "candidates" / candidate["id"] / "report.json"
        if report_path.is_file():
            try:
                report = json.loads(report_path.read_text(encoding="utf-8"))
                for endpoint in report.get("endpoints", []):
                    if (str(endpoint.get("handler_address", "")).lower() == str(address).lower() or
                            endpoint.get("handler") == name or
                            endpoint.get("handler_name") == name):
                        uri = endpoint.get("endpoint") or endpoint.get("uri") or ""
                        route = _route_keyword(uri)
                        if route:
                            routes.add(route)
            except (OSError, ValueError, TypeError):
                pass
        yield candidate, name, sorted(routes)


def verify_batch(batch_dir: Path, database: Path, model=None, version=None):
    if not database.is_file():
        raise FileNotFoundError(f"Offline CVE database not found: {database}")
    batch = json.loads((batch_dir / "batch.json").read_text(encoding="utf-8"))
    con = sqlite3.connect(f"file:{quote(database.as_posix(), safe='/:')}?mode=ro", uri=True)
    rows = []
    endpoint_map = {}
    for endpoint in batch.get('endpoint_mappings', []):
        uri = endpoint.get('endpoint') or endpoint.get('uri') or ''
        keyword = _route_keyword(uri)
        if keyword:
            endpoint_map.setdefault(keyword.casefold(), {'endpoint': uri, 'keyword': keyword,
                'mapping_status': endpoint.get('mapping_status', 'candidate'),
                'handler': endpoint.get('handler'), 'handler_address': endpoint.get('handler_address'),
                'matches': {}})
    try:
        for candidate, function, routes in _candidate_rows(batch_dir, batch):
            candidates = [x for x in [function, *routes] if x]
            keywords = list(dict.fromkeys(
                x for x in candidates
                if x.casefold() not in {name.casefold() for name in GENERIC_SYMBOLS}
                and not re.match(r"^(FUN_|sub_|thunk_|LAB_|unknown)", x, re.I)))
            matches = {}
            related = {}
            for keyword in keywords:
                tokens = _tokens(keyword)
                if not tokens:
                    continue
                # Require the complete function/route spelling as one indexed token.
                token = keyword.casefold()
                if token not in tokens:
                    continue
                for cve_id, description in con.execute(
                        "SELECT c.cve_id,c.description FROM terms t "
                        "JOIN cves c ON c.cve_id=t.cve_id WHERE t.term=?", (token,)):
                    target = matches if _description_contains_full_keyword(keyword, description) else related
                    target.setdefault(cve_id, {"id": cve_id, "keyword": keyword,
                        "searched_as": ('function' if keyword == function else 'endpoint'),
                        "description": description[:900],
                        "model_match": _context_matches(description, model, version)[0],
                        "version_match": _context_matches(description, model, version)[1]})
            context_matches = ([m for m in matches.values() if m['model_match'] and m['version_match']]
                               if model and version else [])
            exact_name_matches = [m for m in matches.values() if m['model_match'] or m['version_match']]
            common_only = any(k.casefold() in COMMON_NAME_KEYWORDS for k in keywords)
            rows.append({"candidate_id": candidate.get("id"), "function": function,
                         "routes": routes, "keywords": keywords,
                         "skipped_generic_names": [x for x in candidates if x not in keywords],
                         "verdict": ("model_version_match" if context_matches else
                                     "name_only" if matches and not common_only else
                                     "common_name_only" if matches else
                                     "related_only" if related else
                                     "no_searchable_name" if not keywords else "no_name_match"),
                         "matches": sorted(context_matches or matches.values(), key=lambda x: x["id"]),
                         "all_name_matches": sorted(matches.values(), key=lambda x: x["id"]),
                         "related_matches": sorted(related.values(), key=lambda x: x["id"])})
            # Search every extracted endpoint independently. This keeps useful route
            # clues searchable even when IDA has not proved which function handles it.
            for route in routes:
                endpoint_map.setdefault(route.casefold(), {'endpoint': route, 'keyword': route,
                'mapping_status': 'candidate_report_link', 'handler': function,
                    'handler_address': (candidate.get('function') or {}).get('address'), 'matches': {}})
        for item in endpoint_map.values():
            token = item['keyword'].casefold()
            if token in {name.casefold() for name in GENERIC_SYMBOLS} or not token:
                item['verdict'] = 'no_searchable_name'
                continue
            related = {}
            for cve_id, description in con.execute(
                    "SELECT c.cve_id,c.description FROM terms t JOIN cves c ON c.cve_id=t.cve_id WHERE t.term=?",
                    (token,)):
                target = item['matches'] if _description_contains_full_keyword(item['keyword'], description) else related
                target.setdefault(cve_id, {'id': cve_id, 'keyword': item['keyword'],
                    'searched_as': 'endpoint', 'description': description[:900],
                    'model_match': _context_matches(description, model, version)[0],
                    'version_match': _context_matches(description, model, version)[1]})
            item['matches'] = sorted(item['matches'].values(), key=lambda x: x['id'])
            item['related_matches'] = sorted(related.values(), key=lambda x: x['id'])
            context_matches = ([m for m in item['matches'] if m['model_match'] and m['version_match']]
                               if model and version else [])
            item['all_name_matches'] = item['matches']
            item['matches'] = sorted(context_matches or item['matches'], key=lambda x: x['id'])
            common_only = item['keyword'].casefold() in COMMON_NAME_KEYWORDS
            item['verdict'] = ('model_version_match' if context_matches else
                           'name_only' if item['matches'] and not common_only else
                           'common_name_only' if item['matches'] else
                           'related_only' if related else 'no_name_match')
    finally:
        con.close()
    return {"source": "local_nvd_database", "database": str(database),
            "batch_directory": str(batch_dir),
            "model": model or "",
            "version": version or "",
            "notice": "名称匹配仅用于新颖性线索；不表示该 CVE 影响本固件。未命中不表示漏洞是新的。",
            "counts": {"candidates": len(rows),
                       "possible_match": sum(x["verdict"] in {"model_version_match", "name_only"} for x in rows),
                       "model_version_match": sum(x["verdict"] == "model_version_match" for x in rows),
                       "common_name_only": sum(x["verdict"] == "common_name_only" for x in rows),
                       "related_only": sum(x["verdict"] == "related_only" for x in rows),
                       "no_name_match": sum(x["verdict"] == "no_name_match" for x in rows),
                       "no_searchable_name": sum(x["verdict"] == "no_searchable_name" for x in rows),
                       "endpoint_names": len(endpoint_map),
                       "endpoint_possible_match": sum(x.get('verdict') in {'model_version_match', 'name_only'} for x in endpoint_map.values()),
                       "endpoint_model_version_match": sum(x.get('verdict') == 'model_version_match' for x in endpoint_map.values()),
                       "endpoint_common_name_only": sum(x.get('verdict') == 'common_name_only' for x in endpoint_map.values()),
                       "endpoint_related_only": sum(x.get('verdict') == 'related_only' for x in endpoint_map.values())},
            "candidates": rows, "endpoint_searches": list(endpoint_map.values())}


def save_report(batch_dir: Path, result):
    json_path = batch_dir / "cve-verification.json"
    md_path = batch_dir / "cve-verification.md"
    json_path.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    lines = ["# 离线 CVE 名称核对", "",
             "按候选函数名和可提取的网页接口名分别搜索 CVE 描述；型号和版本只用于筛选描述线索，不代表已经完成代码核验。",
             "", f"- 数据库：`{result['database']}`",
             f"- 型号：{result.get('model') or '未提供'}；版本：{result.get('version') or '未提供'}",
             f"- 候选：{result['counts']['candidates']}；型号版本匹配：{result['counts']['model_version_match']}；仅名称匹配：{result['counts']['possible_match'] - result['counts']['model_version_match']}；通用词噪声：{result['counts']['common_name_only']}；仅相关词：{result['counts']['related_only']}；未命中：{result['counts']['no_name_match']}；缺少名称：{result['counts']['no_searchable_name']}",
             f"- 说明：{result['notice']}", "", "| 候选 | 函数 | 路由线索 | 结果 | CVE 线索 |",
             "|---|---|---|---|---|"]
    for row in result["candidates"]:
        ids = ", ".join(x["id"] + "（" + x["keyword"] + "）" for x in row["matches"]) or "—"
        lines.append(f"| {row['candidate_id']} | {row['function']} | {', '.join(row['routes']) or '—'} | {row['verdict']} | {ids} |")
    lines += ['', '## 网页接口名独立核对', '',
              '接口名单独搜索；未确认处理函数的接口线索不会算作某个函数的漏洞命中。', '',
              '| 接口名 | 映射状态 | 处理函数 | 结果 | 完整名称命中 |',
              '|---|---|---|---|---|']
    for row in result.get('endpoint_searches', []):
        ids = ', '.join(x['id'] + '（' + x['keyword'] + '）' for x in row.get('matches', [])) or '—'
        lines.append(f"| {row['endpoint']} | {row.get('mapping_status', 'unknown')} | {row.get('handler') or '未确认'} | {row.get('verdict', 'unknown')} | {ids} |")
    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return json_path, md_path


def attach_to_batch(batch_dir: Path, result, json_path: Path, md_path: Path):
    report_path = batch_dir / "report.json"
    if report_path.is_file():
        report = json.loads(report_path.read_text(encoding="utf-8"))
        report["offline_cve_verification"] = {
            "status": "completed", "report_json": json_path.name,
            "report_markdown": md_path.name, "counts": result["counts"],
            "notice": result["notice"]}
        report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n",
                               encoding="utf-8")
    summary_path = batch_dir / "report.md"
    if summary_path.is_file():
        content = summary_path.read_text(encoding="utf-8")
        marker = "## 离线 CVE 名称核对"
        if marker in content:
            content = content.split(marker, 1)[0].rstrip()
        content += (f"\n\n{marker}\n\n"
                    f"- 可能命中：{result['counts']['possible_match']}；未命中：{result['counts']['no_name_match']}。\n"
                    f"- 详情：[Markdown 报告](cve-verification.md)；[JSON 报告](cve-verification.json)。\n"
                    f"- {result['notice']}\n")
        summary_path.write_text(content, encoding="utf-8")
