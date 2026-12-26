# AC15 truth35 自动批量：limit-5 smoke

日期：2026-12-27。

新增 `mango/dynamic/auto_batch.py`：

- 遍历 report-only 目录，跳过 empty `dynamic_queue`
- 逐函数调用 `auto_loop.run_for_folder(... run_dynamic=True)`
- 记录 elapsed_s / dynamic_verdicts / positive_chains / profile
- `--truth` 时计算 `truth_tested`、`truth_positive_functions`、召回

实际 `--limit 5`（前 5 个 report）：

| function | status | elapsed |
|---|---|---:|
| formWriteFacMac | no_positive | 32.7s |
| formQuickIndex | skipped_no_queue | - |
| formSetClientState | no_positive | 114.5s |
| formSetSpeedWan | positive (dynamic_crash 1) | 21.4s |
| formSetQosBand | no_positive | 45.3s |

- truth_tested=4，truth_positive=[formsetcfm? no → formsetspeedwan]
- recall_on_tested_truth=0.25（仅这 4 个可测 truth 的函数）
- 整批耗时 214.0s
- `tests/test_auto_batch.py` 1 个测试
