# Cloud Agent Eval

- date: 2026-12-23 15:22:33
- label: `accuracy-tool-r1-20261223`
- tasks: `bench\cloud-accuracy-tool-eval-20261223.json`
- config: `D:\chatgpt\mango-sync\config.json`
- cost proxy: model requests + online search/fetch counts (no token pricing)

## Summary

```json
{
  "tasks": 20,
  "completed": 20,
  "checks_passed": 66,
  "checks_total": 66,
  "all_checks_pass_tasks": 20,
  "model_requests_total": 53,
  "tool_calls_total": 80,
  "failed_tools_total": 0,
  "json_repairs_total": 0,
  "gate_rejections_total": 0,
  "online_search_requests_total": 0,
  "online_fetch_requests_total": 0,
  "online_cost_upper_bound_cny_total": 0,
  "recommendations_total": 45,
  "findings_total": 6,
  "prompt_tokens_total": 333428,
  "completion_tokens_total": 22680,
  "total_tokens_total": 356108,
  "calls_with_usage_total": 53,
  "calls_missing_usage_total": 0,
  "prompt_chars_total": 1060297,
  "finish_normalizations_total": 0,
  "json_valid_rate_mean": 1.0,
  "seconds_total_wall": 402.6,
  "accuracy": {
    "tasks": 20,
    "pass_at_1": 20,
    "pass_at_1_rate": 1.0,
    "protocol_pass": 20,
    "protocol_pass_rate": 1.0,
    "mean_tool_precision": 1.0,
    "mean_required_tool_recall": 1.0,
    "mean_arg_accuracy": 1.0,
    "any_of_hit_rate": 1.0
  }
}
```

## Per task

| task | workflow | status | rounds | tools | reqs | tokens | failed | repairs | review | findings | recs | secs | checks |
|---|---|---|---:|---:|---:|---:|---:|---:|---|---:|---:|---:|---|
| TD01-rootfs-static-audit | tool_discovery | completed | 3 | 3 | 3 | 17459 | 0 | 0 | insufficient_evidence | 0 | 3 | 21.51 | workflow=✓, completed=✓, review_status=✓ |
| TD02-rootfs-credential-quickcheck | tool_discovery | completed | 3 | 2 | 3 | 14812 | 0 | 0 | insufficient_evidence | 0 | 3 | 12.35 | workflow=✓, completed=✓, review_status=✓ |
| TD03-rootfs-elf-hardening-sbom | tool_discovery | completed | 3 | 3 | 3 | 20566 | 0 | 0 | insufficient_evidence | 0 | 3 | 17.54 | workflow=✓, completed=✓, review_status=✓ |
| TD04-rootfs-permissions-keys | tool_discovery | completed | 3 | 2 | 3 | 14669 | 0 | 0 | insufficient_evidence | 0 | 3 | 16.19 | workflow=✓, completed=✓, review_status=✓ |
| TD05-discovery-only-static | tool_discovery | completed | 2 | 1 | 2 | 6622 | 0 | 0 | insufficient_evidence | 0 | 3 | 11.05 | workflow=✓, completed=✓, review_status=✓ |
| TD06-discovery-only-unpacking | tool_discovery | completed | 2 | 1 | 2 | 6676 | 0 | 0 | insufficient_evidence | 0 | 6 | 10.89 | workflow=✓, completed=✓, review_status=✓ |
| TD07-discovery-only-emulation | tool_discovery | completed | 2 | 1 | 2 | 6781 | 0 | 0 | insufficient_evidence | 0 | 5 | 12.44 | workflow=✓, completed=✓, review_status=✓ |
| TD08-discovery-only-overflow | tool_discovery | completed | 2 | 1 | 2 | 5730 | 0 | 0 | insufficient_evidence | 0 | 3 | 10.88 | workflow=✓, completed=✓, review_status=✓ |
| TD09-rootfs-audit-rephrase | tool_discovery | completed | 3 | 3 | 3 | 20736 | 0 | 0 | insufficient_evidence | 0 | 3 | 20.42 | workflow=✓, completed=✓, review_status=✓ |
| TD10-rootfs-credential-report | tool_discovery | completed | 3 | 3 | 3 | 17174 | 0 | 0 | insufficient_evidence | 0 | 3 | 19.26 | workflow=✓, completed=✓, review_status=✓ |
| TD11-rootfs-audit-two-tools | tool_discovery | completed | 3 | 2 | 3 | 13463 | 0 | 0 | insufficient_evidence | 0 | 2 | 14.78 | workflow=✓, completed=✓, review_status=✓ |
| TD12-rootfs-fwsift-explicit | tool_discovery | completed | 3 | 2 | 3 | 14802 | 0 | 0 | insufficient_evidence | 0 | 2 | 13.06 | workflow=✓, completed=✓, review_status=✓ |
| TD13-rootfs-firmware-auditor-explicit | tool_discovery | completed | 2 | 2 | 2 | 10200 | 0 | 0 | insufficient_evidence | 0 | 3 | 15.95 | workflow=✓, completed=✓, review_status=✓ |
| TD14-rootfs-missing-path | tool_discovery | completed | 2 | 1 | 2 | 6549 | 0 | 0 | insufficient_evidence | 0 | 3 | 9.41 | workflow=✓, completed=✓, review_status=✓ |
| TE01-addwifimacfilter | autonomous_static_analysis | completed | 3 | 8 | 3 | 24685 | 0 | 0 | supported | 1 | 0 | 24.95 | workflow=✓, completed=✓, review_status=✓, tools_any=✓ |
| TE02-formsetiptv | autonomous_static_analysis | completed | 3 | 9 | 3 | 27040 | 0 | 0 | supported | 1 | 0 | 35.37 | workflow=✓, completed=✓, review_status=✓, tools_any=✓ |
| TE03-r7webssecurityhandler | autonomous_static_analysis | completed | 4 | 12 | 4 | 50181 | 0 | 0 | supported | 1 | 0 | 38.05 | workflow=✓, completed=✓, review_status=✓, tools_any=✓ |
| TE04-fromadvsetlanip | autonomous_static_analysis | completed | 3 | 10 | 3 | 37546 | 0 | 0 | insufficient_evidence | 1 | 0 | 32.6 | workflow=✓, completed=✓, review_status=✓, tools_any=✓ |
| TE05-form_fast_setting_wifi_set | autonomous_static_analysis | completed | 2 | 7 | 2 | 19102 | 0 | 0 | supported | 1 | 0 | 28.84 | workflow=✓, completed=✓, review_status=✓, tools_any=✓ |
| TE06-formsetpptpuserlist | autonomous_static_analysis | completed | 2 | 7 | 2 | 21315 | 0 | 0 | supported | 1 | 0 | 29.24 | workflow=✓, completed=✓, review_status=✓, tools_any=✓ |

## Tool/protocol accuracy

```json
{
  "tasks": 20,
  "pass_at_1": 20,
  "pass_at_1_rate": 1.0,
  "protocol_pass": 20,
  "protocol_pass_rate": 1.0,
  "mean_tool_precision": 1.0,
  "mean_required_tool_recall": 1.0,
  "mean_arg_accuracy": 1.0,
  "any_of_hit_rate": 1.0
}
```

## Notes

- `checks` are derived from each task's `expects` in the eval JSON; they are diagnostic, not a formal proof of correctness.
- `json_valid_rate_first_pass = (initial responses - repair responses) / initial responses` is a repair-based proxy, not a tokenizer/parser re-run.
- `tools_any` means at least one of the expected tools appears in the evidence ledger.
