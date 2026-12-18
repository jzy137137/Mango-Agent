"""Small health/triage summary for a study run."""
from __future__ import annotations


def build(report, keep=None, cve=None, observation=None):
    chains = report.get("flow", {}).get("chains", []) if report else []
    reviews = report.get("reviews", []) if report else []
    keep = keep or {}
    summary = {
        "address": report.get("address") if report else None,
        "analysis_status": report.get("analysis_status") if report else None,
        "chains": len(chains),
        "reviews": len(reviews),
        "decision": keep.get("decision"),
        "endpoint_mapped": bool(report.get("endpoints")) if report else False,
        "cve_status": (cve or {}).get("applicability"),
        "observation_status": (observation or {}).get("status"),
        "limits": [],
    }
    if not chains:
        summary["limits"].append("no_chain")
    if not summary["endpoint_mapped"]:
        summary["limits"].append("endpoint_not_mapped")
    if not reviews:
        summary["limits"].append("no_review")
    return summary


def render_markdown(summary):
    lines = ["# 固件分析摘要", "",
             f"- 函数：`{summary.get('address')}`",
             f"- 状态：`{summary.get('analysis_status')}`",
             f"- 候选链：{summary.get('chains')}",
             f"- review：{summary.get('reviews')}",
             f"- decision：`{summary.get('decision')}`",
             f"- 端点映射：{summary.get('endpoint_mapped')}",
             f"- CVE：`{summary.get('cve_status')}`",
             f"- 动态观察：`{summary.get('observation_status')}`"]
    if summary.get("limits"):
        lines += ["", "## 缺口", ""]
        lines += [f"- `{item}`" for item in summary["limits"]]
    return "\n".join(lines) + "\n"
