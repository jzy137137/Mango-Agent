# Cloud Agent Eval

- date: 2026-12-23 14:25:40
- label: `cloud-online-ab-20261223`
- tasks: `bench\cloud-online-ab-20261223.json`
- config: `D:\chatgpt\mango-sync\config.json`
- cost proxy: model requests + online search/fetch counts (no token pricing)

## Summary

```json
{
  "tasks": 2,
  "completed": 2,
  "checks_passed": 12,
  "checks_total": 12,
  "all_checks_pass_tasks": 2,
  "model_requests_total": 6,
  "tool_calls_total": 3,
  "failed_tools_total": 0,
  "json_repairs_total": 0,
  "gate_rejections_total": 2,
  "online_search_requests_total": 2,
  "online_fetch_requests_total": 0,
  "recommendations_total": 6,
  "findings_total": 0,
  "json_valid_rate_mean": 1.0,
  "seconds_total_wall": 24.3,
  "online_cost_upper_bound_cny_total": 0.02
}
```

## Per task

| task | workflow | status | rounds | tools | reqs | failed | repairs | review | findings | recs | secs | checks |
|---|---|---|---:|---:|---:|---:|---:|---|---:|---:|---:|---|
| M4A-tool-discovery-offline-only | tool_discovery | completed | 2 | 1 | 2 | 0 | 0 | insufficient_evidence | 0 | 3 | 7.47 | workflow=✓, completed=✓, review_status=✓, recommendations=✓, online_search_cap=✓ |
| M4B-tool-discovery-online-allowed | tool_discovery | completed | 3 | 2 | 4 | 0 | 0 | insufficient_evidence | 0 | 3 | 15.98 | workflow=✓, completed=✓, review_status=✓, recommendations=✓, online_search_cap=✓, online_search_used=✓, online_fetch_cap=✓ |

## Notes

- `checks` are derived from each task's `expects` in the eval JSON; they are diagnostic, not a formal proof of correctness.
- `json_valid_rate_first_pass = (initial responses - repair responses) / initial responses` is a repair-based proxy, not a tokenizer/parser re-run.
- `tools_any` means at least one of the expected tools appears in the evidence ledger.
