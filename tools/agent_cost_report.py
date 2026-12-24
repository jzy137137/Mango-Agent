"""Summarize cost/efficiency of saved blind-ranked AC20 runs (no API calls).

Reads existing ``bench/accuracy-blind-ranked-*.json`` records and reports:
  - candidate / prefilter / API-case counts and prefilter skip rate
  - truth supported / non-truth supported / precision (relative NVD truth)
  - rounds / tools / requests / tokens / seconds, overall and per API case
  - tokens per truth and tokens per supported finding
  - billable tokens: rule-mock records are marked 0 (their token counts are mock)

Usage:
  python tools/agent_cost_report.py --record bench/a.json --record bench/b.json \
      --out-json bench/cost.json --out-md docs/cost.md
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _kind(label: str, path: Path) -> str:
    text = f"{label} {path.name}".lower()
    if "rule" in text or "mock" in text:
        return "rule-mock"
    return "model"


def summarize(path):
    path = Path(path)
    if not path.is_absolute():
        path = ROOT / path
    data = json.loads(path.read_text(encoding="utf-8"))
    s = data.get("summary") or {}
    runs = data.get("runs") or []
    label = data.get("label") or path.stem
    kind = _kind(str(label), path)
    api_runs = [r for r in runs if not r.get("prefiltered")]
    selected = s.get("selected_candidates", len(runs))
    prefiltered = s.get("prefiltered_candidates", sum(1 for r in runs if r.get("prefiltered")))
    api_cases = s.get("api_processed", len(api_runs))
    tp = s.get("truth_supported", sum(1 for r in runs if r.get("truth_supported")))
    non = s.get("non_truth_supported", sum(1 for r in runs if r.get("non_truth_supported")))
    supported = tp + non
    precision = round(tp / supported, 4) if supported else None
    requests = s.get("total_model_requests", sum(r.get("model_requests", 0) for r in runs))
    tokens = s.get("total_tokens", sum(r.get("total_tokens", 0) for r in runs))
    seconds = s.get("total_seconds_wall", round(sum(r.get("seconds_wall", 0) for r in runs), 1))
    api_rounds = [r.get("rounds", 0) for r in api_runs]
    api_tools = [r.get("tool_calls", 0) for r in api_runs]
    mean_rounds_api = round(sum(api_rounds) / len(api_rounds), 2) if api_rounds else None
    mean_tools_api = round(sum(api_tools) / len(api_tools), 2) if api_tools else None
    billable = 0 if kind == "rule-mock" else tokens
    return {
        "record": str(path.relative_to(ROOT)) if path.is_relative_to(ROOT) else str(path),
        "label": label,
        "kind": kind,
        "candidates": selected,
        "prefiltered": prefiltered,
        "prefilter_skip_rate": round(prefiltered / selected, 4) if selected else None,
        "api_cases": api_cases,
        "truth_n": s.get("truth_n"),
        "truth_supported": tp,
        "non_truth_supported": non,
        "supported_total": supported,
        "precision": precision,
        "mean_rounds_api": mean_rounds_api,
        "mean_tools_api": mean_tools_api,
        "mean_rounds_all": s.get("mean_rounds"),
        "mean_tools_all": s.get("mean_tool_calls"),
        "requests": requests,
        "tokens": tokens,
        "billable_tokens": billable,
        "mock_tokens": tokens if kind == "rule-mock" else 0,
        "tokens_per_truth": round(billable / tp, 1) if tp else None,
        "tokens_per_supported": round(billable / supported, 1) if supported and billable else None,
        "seconds": seconds,
        "seconds_per_api_case": round(seconds / api_cases, 2) if api_cases else None,
    }


def _fmt(v):
    if v is None:
        return "—"
    if isinstance(v, float):
        return f"{v:g}"
    return str(v)


def to_markdown(rows):
    lines = [
        "| 记录 | 类型 | 候选 | Prefilter | API cases | TP | Non-truth |  Precision | Rounds/API | Tools/API | Requests | Billable tokens | Tokens/TP | Seconds |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for r in rows:
        lines.append("| `{}` | {} | {} | {} ({:.1%}) | {} | {}/{} | {} | {} | {} | {} | {} | {} | {} | {} |".format(
            r["label"], r["kind"], r["candidates"], r["prefiltered"],
            r["prefilter_skip_rate"] or 0, r["api_cases"], r["truth_supported"], r["truth_n"] or "—",
            r["non_truth_supported"], _fmt(r["precision"]), _fmt(r["mean_rounds_api"]),
            _fmt(r["mean_tools_api"]), r["requests"],
            r["billable_tokens"], _fmt(r["tokens_per_truth"]), _fmt(r["seconds"])))
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--record", action="append", required=True, help="record json path (repeatable)")
    ap.add_argument("--out-json")
    ap.add_argument("--out-md")
    args = ap.parse_args()
    rows = [summarize(p) for p in args.record]
    if args.out_json:
        Path(args.out_json).write_text(json.dumps(rows, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    md = to_markdown(rows)
    if args.out_md:
        Path(args.out_md).write_text(md + "\n", encoding="utf-8")
    print(md)


if __name__ == "__main__":
    main()
