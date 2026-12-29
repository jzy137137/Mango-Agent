# 6 case 完整回归（Round 19：Round 27 review 候选与 format payload 后）

日期：2026-12-29。

Round 27 增加 review 候选动态验证（`review_candidate` / `review_queue` /
`include_review`）与 printf 族 format 参数位置的 `%s`/`%08x` 载荷。按顺序
完整重跑 6 case：

| case | 实测 / tested truth | 漏报 | 耗时 |
|---|---:|---|---:|
| D-Link DIR-615 C2 | 2/2 | — | 15.2s |
| D-Link R32 | 3/3 | — | 20.2s |
| D-Link M60 A1 1.12.B01 | 3/3 | — | 11.0s |
| D-Link DIR-816L 2.06.B01 | 5/6 | `sub_40f700` | 177.6s |
| Edimax BR-6478AC V2 | 6/6 | — | 522.9s |
| D-Link M32 A1 1.11B02 | 2/2 | — | 3.4s |

合计 **21/22 = 95.5%**，与基线一致；6 个 `case_runner` 全部 `rc=0`。
DIR-816L 仍只漏 `sub_40f700`；Edimax 有 26 个 truth 之外的 tool-only 函数，
没有增加 truth 漏报。

本轮与 Round 18 的 21/22 完全一致，说明 Round 27 的 review 候选入队与
format payload 对现有 6 case report 集没有产生回退（扫描也确认这些 report
集中 review 候选为 0、queued format 参数链为 0）。

## 验证

- 6 个 `case_runner` 全部 `rc=0`
- 结束后无残留 80 监听，也无残留 qemu/case_runner 进程
- 全量测试：**753 passed / 4 skipped**（Round 27 代码）
- Round 18（Round 26 代码）：21/22；Round 19（Round 27 代码）：21/22

## 证据

- `docs/evidence/2026-12-29-six-case-regression-round19/results/*.json`
- `docs/evidence/2026-12-29-six-case-regression-round19/logs/*.log`
- `docs/evidence/2026-12-29-six-case-regression-round19/rc.txt`
- `docs/evidence/2026-12-29-six-case-regression-round19/run.log`
- `docs/evidence/2026-12-29-six-case-regression-round19/full-test.log`
