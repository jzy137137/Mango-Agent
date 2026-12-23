# Cloud Agent Eval

- date: 2026-12-23 15:02:22
- label: `accuracy-tool-r0`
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
  "model_requests_total": 50,
  "tool_calls_total": 76,
  "failed_tools_total": 0,
  "json_repairs_total": 0,
  "gate_rejections_total": 0,
  "online_search_requests_total": 0,
  "online_fetch_requests_total": 0,
  "online_cost_upper_bound_cny_total": 0,
  "recommendations_total": 43,
  "findings_total": 6,
  "prompt_tokens_total": 312244,
  "completion_tokens_total": 21374,
  "total_tokens_total": 333618,
  "calls_with_usage_total": 50,
  "calls_missing_usage_total": 0,
  "prompt_chars_total": 991704,
  "finish_normalizations_total": 0,
  "json_valid_rate_mean": 1.0,
  "seconds_total_wall": 406.6,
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
| TD01-rootfs-static-audit | tool_discovery | completed | 3 | 2 | 3 | 14630 | 0 | 0 | insufficient_evidence | 0 | 4 | 16.69 | workflow=✓, completed=✓, review_status=✓ |
| TD02-rootfs-credential-quickcheck | tool_discovery | completed | 3 | 2 | 3 | 14894 | 0 | 0 | insufficient_evidence | 0 | 2 | 12.17 | workflow=✓, completed=✓, review_status=✓ |
| TD03-rootfs-elf-hardening-sbom | tool_discovery | completed | 2 | 3 | 2 | 13328 | 0 | 0 | insufficient_evidence | 0 | 4 | 20.19 | workflow=✓, completed=✓, review_status=✓ |
| TD04-rootfs-permissions-keys | tool_discovery | completed | 3 | 4 | 3 | 18365 | 0 | 0 | insufficient_evidence | 0 | 3 | 15.17 | workflow=✓, completed=✓, review_status=✓ |
| TD05-discovery-only-static | tool_discovery | completed | 2 | 1 | 2 | 5947 | 0 | 0 | insufficient_evidence | 0 | 3 | 8.43 | workflow=✓, completed=✓, review_status=✓ |
| TD06-discovery-only-unpacking | tool_discovery | completed | 2 | 1 | 2 | 6516 | 0 | 0 | insufficient_evidence | 0 | 6 | 8.4 | workflow=✓, completed=✓, review_status=✓ |
| TD07-discovery-only-emulation | tool_discovery | completed | 2 | 1 | 2 | 6284 | 0 | 0 | insufficient_evidence | 0 | 3 | 6.69 | workflow=✓, completed=✓, review_status=✓ |
| TD08-discovery-only-overflow | tool_discovery | completed | 2 | 1 | 2 | 6583 | 0 | 0 | insufficient_evidence | 0 | 3 | 9.35 | workflow=✓, completed=✓, review_status=✓ |
| TD09-rootfs-audit-rephrase | tool_discovery | completed | 2 | 3 | 2 | 13133 | 0 | 0 | insufficient_evidence | 0 | 3 | 18.16 | workflow=✓, completed=✓, review_status=✓ |
| TD10-rootfs-credential-report | tool_discovery | completed | 2 | 3 | 2 | 12593 | 0 | 0 | insufficient_evidence | 0 | 3 | 13.97 | workflow=✓, completed=✓, review_status=✓ |
| TD11-rootfs-audit-two-tools | tool_discovery | completed | 3 | 2 | 3 | 13351 | 0 | 0 | insufficient_evidence | 0 | 2 | 13.27 | workflow=✓, completed=✓, review_status=✓ |
| TD12-rootfs-fwsift-explicit | tool_discovery | completed | 3 | 2 | 3 | 15151 | 0 | 0 | insufficient_evidence | 0 | 2 | 15.52 | workflow=✓, completed=✓, review_status=✓ |
| TD13-rootfs-firmware-auditor-explicit | tool_discovery | completed | 2 | 2 | 2 | 10092 | 0 | 0 | insufficient_evidence | 0 | 2 | 12.3 | workflow=✓, completed=✓, review_status=✓ |
| TD14-rootfs-missing-path | tool_discovery | completed | 2 | 1 | 2 | 6547 | 0 | 0 | insufficient_evidence | 0 | 3 | 8.39 | workflow=✓, completed=✓, review_status=✓ |
| TE01-addwifimacfilter | autonomous_static_analysis | completed | 4 | 8 | 4 | 34525 | 0 | 0 | insufficient_evidence | 1 | 0 | 31.28 | workflow=✓, completed=✓, review_status=✓, tools_any=✓ |
| TE02-formsetiptv | autonomous_static_analysis | completed | 3 | 9 | 3 | 27993 | 0 | 0 | supported | 1 | 0 | 37.49 | workflow=✓, completed=✓, review_status=✓, tools_any=✓ |
| TE03-r7webssecurityhandler | autonomous_static_analysis | completed | 3 | 9 | 3 | 37099 | 0 | 0 | supported | 1 | 0 | 36.47 | workflow=✓, completed=✓, review_status=✓, tools_any=✓ |
| TE04-fromadvsetlanip | autonomous_static_analysis | completed | 2 | 7 | 2 | 23604 | 0 | 0 | supported | 1 | 0 | 33.62 | workflow=✓, completed=✓, review_status=✓, tools_any=✓ |
| TE05-form_fast_setting_wifi_set | autonomous_static_analysis | completed | 2 | 7 | 2 | 19112 | 0 | 0 | supported | 1 | 0 | 43.73 | workflow=✓, completed=✓, review_status=✓, tools_any=✓ |
| TE06-formsetpptpuserlist | autonomous_static_analysis | completed | 3 | 8 | 3 | 33871 | 0 | 0 | supported | 1 | 0 | 36.68 | workflow=✓, completed=✓, review_status=✓, tools_any=✓ |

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
