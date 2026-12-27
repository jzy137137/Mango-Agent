"""Evidence-backed verdict states. A candidate is not a confirmed vulnerability."""
from __future__ import annotations

CANDIDATE = "candidate"
CVE_APPLICABLE = "cve_applicable_candidate"
OBSERVED = "observed"
EXCLUDED = "excluded"
NOT_ANALYZED = "not_analyzed"
NOT_RUN = "not_run"

LABEL = {
    CANDIDATE: "静态候选",
    CVE_APPLICABLE: "CVE 版本适用候选",
    OBSERVED: "已观察",
    EXCLUDED: "已排除",
    NOT_ANALYZED: "未分析",
    NOT_RUN: "未运行",
}


def classify(chain_kept, review_status=None, cve_status=None, observed=False):
    """Map static/dynamic evidence to one conservative state."""
    if observed:
        return OBSERVED
    if review_status in {"contradicted", "excluded"}:
        return EXCLUDED
    if not chain_kept:
        return NOT_ANALYZED
    if cve_status == "matched":
        return CVE_APPLICABLE
    return CANDIDATE


def summarize(items):
    counts = {state: 0 for state in LABEL}
    for item in items:
        state = item.get("verdict") if isinstance(item, dict) else item
        counts[state if state in counts else NOT_ANALYZED] += 1
    return counts
