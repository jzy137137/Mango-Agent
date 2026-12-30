import json
from collections import Counter
from pathlib import Path


BASE = Path("/home/vboxuser/ac15-cached-replay")
REPORTS = BASE / "reports"
OUT = BASE / "out"


rows = []
dynamic_files = 0
for path in sorted(REPORTS.glob("*/dynamic.json")):
    dynamic_files += 1
    report = path.parent.name
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    for item in data.get("results") or []:
        function = item.get("function")
        chain_index = item.get("chain_index")
        for row_index, row in enumerate(item.get("rows") or []):
            result = row.get("result") or {}
            identity = (row.get("service_identity")
                        or result.get("service_identity") or {})
            request = row.get("req") or {}
            rows.append({
                "folder": report,
                "function": function,
                "chain_index": chain_index,
                "row_index": row_index,
                "status": result.get("status"),
                "param": request.get("param"),
                "service_identity": identity,
            })

statuses = Counter(str(row.get("status")) for row in rows)
identity_rows = [row for row in rows if isinstance(
    row.get("service_identity"), dict) and row["service_identity"]]
verified_true = sum(
    1 for row in identity_rows if row["service_identity"].get("verified") is True)
verified_false = sum(
    1 for row in identity_rows if row["service_identity"].get("verified") is False)
stats = {
    "schema": "mango-ac15-cached-discovery-pipeline-identity/1",
    "dynamic_files": dynamic_files,
    "rows": len(rows),
    "row_statuses": dict(statuses),
    "with_identity": len(identity_rows),
    "verified_true": verified_true,
    "verified_false": verified_false,
    "note": ("flattened from reports/*/dynamic.json produced by the "
             "cached-discovery/repair pipeline replay"),
}
(OUT / "identity-summary.json").write_text(
    json.dumps(stats, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
(OUT / "rows.json").write_text(
    json.dumps({
        "schema": "mango-ac15-cached-discovery-pipeline-rows/1",
        "rows": rows,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
print(json.dumps(stats, ensure_ascii=True, indent=2))
