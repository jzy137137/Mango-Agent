# Cloud Agent Eval

- date: 2026-12-23 16:43:32
- label: `mock-smoke`
- tasks: `bench\cloud-agent-eval-20261223.json`
- config: `D:\chatgpt\mango-sync\config.mock.json`
- cost proxy: model requests + online search/fetch counts (no token pricing)

## Summary

```json
{
  "tasks": 1,
  "completed": 1,
  "checks_passed": 3,
  "checks_total": 4,
  "all_checks_pass_tasks": 0,
  "model_requests_total": 1,
  "tool_calls_total": 0,
  "failed_tools_total": 0,
  "json_repairs_total": 0,
  "gate_rejections_total": 0,
  "online_search_requests_total": 0,
  "online_fetch_requests_total": 0,
  "online_cost_upper_bound_cny_total": 0,
  "recommendations_total": 0,
  "findings_total": 0,
  "prompt_tokens_total": 1466,
  "completion_tokens_total": 63,
  "total_tokens_total": 1529,
  "calls_with_usage_total": 1,
  "calls_missing_usage_total": 0,
  "prompt_chars_total": 5866,
  "finish_normalizations_total": 0,
  "json_valid_rate_mean": 1.0,
  "seconds_total_wall": 0.4,
  "accuracy": null
}
```

## Per task

| task | workflow | status | rounds | tools | reqs | tokens | failed | repairs | review | findings | recs | secs | checks |
|---|---|---|---:|---:|---:|---:|---:|---:|---|---:|---:|---:|---|
| C2-tool-discover-discovery-only | tool_discovery | completed | 1 | 0 | 1 | 1529 | 0 | 0 | insufficient_evidence | 0 | 0 | 0.05 | workflow=✓, completed=✓, review_status=✓, recommendations=✗ |

## Notes

- `checks` are derived from each task's `expects` in the eval JSON; they are diagnostic, not a formal proof of correctness.
- `json_valid_rate_first_pass = (initial responses - repair responses) / initial responses` is a repair-based proxy, not a tokenizer/parser re-run.
- `tools_any` means at least one of the expected tools appears in the evidence ledger.
