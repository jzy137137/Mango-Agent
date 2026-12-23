# Cloud Agent Eval

- date: 2026-12-23 14:13:55
- label: `cloud-eval-20261223`
- tasks: `bench\cloud-agent-eval-20261223.json`
- config: `D:\chatgpt\mango-sync\config.json`
- cost proxy: model requests + online search/fetch counts (no token pricing)

## Summary

```json
{
  "tasks": 5,
  "completed": 4,
  "checks_passed": 21,
  "checks_total": 22,
  "all_checks_pass_tasks": 4,
  "model_requests_total": 14,
  "tool_calls_total": 31,
  "failed_tools_total": 0,
  "json_repairs_total": 0,
  "gate_rejections_total": 0,
  "online_search_requests_total": 0,
  "online_fetch_requests_total": 0,
  "recommendations_total": 8,
  "findings_total": 2,
  "json_valid_rate_mean": 1.0,
  "seconds_total_wall": 122.2
}
```

## Per task

| task | workflow | status | rounds | tools | reqs | failed | repairs | review | findings | recs | secs | checks |
|---|---|---|---:|---:|---:|---:|---:|---|---:|---:|---:|---|
| C1-tool-discover-rootfs-audit | tool_discovery | completed | 2 | 2 | 2 | 0 | 0 | insufficient_evidence | 0 | 5 | 13.89 | workflow=✓, completed=✓, review_status=✓, recommendations=✓, tools_any=✓ |
| C2-tool-discover-discovery-only | tool_discovery | completed | 2 | 1 | 2 | 0 | 0 | insufficient_evidence | 0 | 3 | 8.46 | workflow=✓, completed=✓, review_status=✓, recommendations=✓ |
| C3-explore-fromAdvSetLanip-cmdi | autonomous_static_analysis | budget_exhausted | 4 | 11 | 4 | 0 | 0 | insufficient_evidence | 0 | 0 | 32.12 | workflow=✓, completed=✗, review_status=✓, tools_any=✓ |
| C4-explore-sub_42210-cmdi | autonomous_static_analysis | completed | 2 | 7 | 2 | 0 | 0 | insufficient_evidence | 1 | 0 | 29.68 | workflow=✓, completed=✓, review_status=✓, tools_any=✓ |
| C5-explore-R7WebsSecurityHandler-cmdi | autonomous_static_analysis | completed | 4 | 10 | 4 | 0 | 0 | supported | 1 | 0 | 35.87 | workflow=✓, completed=✓, review_status=✓, findings=✓, tools_any=✓ |

## Notes

- `checks` are derived from each task's `expects` in the eval JSON; they are diagnostic, not a formal proof of correctness.
- `json_valid_rate_first_pass = (initial responses - repair responses) / initial responses` is a repair-based proxy, not a tokenizer/parser re-run.
- `tools_any` means at least one of the expected tools appears in the evidence ledger.
