# Cloud Agent Eval

- date: 2026-12-23 14:32:57
- label: `cloud-m5-c3-compact`
- tasks: `bench\cloud-agent-eval-20261223.json`
- config: `D:\chatgpt\mango-sync\config.cloud.compact.json`
- cost proxy: model requests + online search/fetch counts (no token pricing)

## Summary

```json
{
  "tasks": 1,
  "completed": 1,
  "checks_passed": 4,
  "checks_total": 4,
  "all_checks_pass_tasks": 1,
  "model_requests_total": 4,
  "tool_calls_total": 12,
  "failed_tools_total": 0,
  "json_repairs_total": 0,
  "gate_rejections_total": 0,
  "online_search_requests_total": 0,
  "online_fetch_requests_total": 0,
  "online_cost_upper_bound_cny_total": 0,
  "recommendations_total": 0,
  "findings_total": 0,
  "prompt_tokens_total": 30766,
  "completion_tokens_total": 1168,
  "total_tokens_total": 31934,
  "calls_with_usage_total": 4,
  "calls_missing_usage_total": 0,
  "prompt_chars_total": 96212,
  "finish_normalizations_total": 0,
  "json_valid_rate_mean": 1.0,
  "seconds_total_wall": 46.4
}
```

## Per task

| task | workflow | status | rounds | tools | reqs | tokens | failed | repairs | review | findings | recs | secs | checks |
|---|---|---|---:|---:|---:|---:|---:|---:|---|---:|---:|---:|---|
| C3-explore-fromAdvSetLanip-cmdi | autonomous_static_analysis | completed | 4 | 12 | 4 | 31934 | 0 | 0 | insufficient_evidence | 0 | 0 | 45.78 | workflow=✓, completed=✓, review_status=✓, tools_any=✓ |

## Notes

- `checks` are derived from each task's `expects` in the eval JSON; they are diagnostic, not a formal proof of correctness.
- `json_valid_rate_first_pass = (initial responses - repair responses) / initial responses` is a repair-based proxy, not a tokenizer/parser re-run.
- `tools_any` means at least one of the expected tools appears in the evidence ledger.
