"""Run CVE verification on fwmap 'keep' chains, independent of model adjudication."""
import json
from pathlib import Path

from mango.evaluation import cve_verification


def _address(value):
    try:
        return hex(int(str(value), 16)).lower()
    except (TypeError, ValueError):
        return ""


def verify(label_path, m2_path, database, out_dir):
    labels = json.loads(Path(label_path).read_text(encoding="utf-8-sig"))
    keep = [row for row in labels.get("chains", []) if row.get("verdict") == "keep"]
    m2 = json.loads(Path(m2_path).read_text(encoding="utf-8-sig"))
    endpoints = m2.get("endpoints", [])
    candidates, seen = [], set()
    for row in keep:
        name = row.get("function") or ""
        if not name or name in seen:
            continue
        seen.add(name)
        candidates.append({"id": f"K{len(candidates) + 1:04d}",
                           "function": {"name": name, "address": _address(row.get("address"))}})
    endpoint_rows = []
    for endpoint in endpoints:
        address = _address(endpoint.get("handler"))
        if not address:
            continue
        endpoint_rows.append({"endpoint": endpoint.get("uri", ""),
                              "handler": endpoint.get("handler_name", ""),
                              "handler_address": address,
                              "mapping_status": "found"})
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    batch = {"candidates": candidates, "endpoint_mappings": endpoint_rows}
    (out / "batch.json").write_text(json.dumps(batch, ensure_ascii=False, indent=2), encoding="utf-8")
    result = cve_verification.verify_batch(out, Path(database))
    cve_verification.save_report(out, result)
    keep_rows = [{"function": c["function"]["name"], "address": c["function"]["address"]}
                 for c in candidates]
    (out / "keep-functions.json").write_text(json.dumps(keep_rows, ensure_ascii=False, indent=2),
                                             encoding="utf-8")
    return result
