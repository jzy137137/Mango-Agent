# 6 case 回归（Round 7：failure-driven runtime probe 接入后）

日期：2026-12-28。

本轮按顺序一次性重跑全部 6 个 case：

| case | 实测 / tested truth | 漏报 | 耗时 |
|---|---:|---|---:|
| D-Link DIR-615 C2 | 2/2 | — | 15.0s |
| D-Link R32 | 3/3 | — | 19.9s |
| D-Link M60 | 3/3 | — | 9.1s |
| D-Link DIR-816L 2.06.B01 | 5/6 | sub_40F700（同旧 baseline） | 214.6s |
| Edimax BR-6478AC V2 | 6/6 | — | 571.8s |
| D-Link M32 | 2/2 | — | 3.2s |

合计 **21/22 = 95.5%**，与旧 baseline / Round 6 一致；结束后无残留 80 监听。

M32 的 `sub_423160` 仍不在 report-backed case 队列中，未计入 tested truth。
这些 case truth 只有正例集合，没有完整负例集，因此不报 precision。

证据：

- `docs/evidence/2026-12-28-six-case-regression-round7/results/*.json`
- `docs/evidence/2026-12-28-six-case-regression-round7/logs/*.log`

本轮 runtime probe 变更只进入新 pipeline / repair loop；6 case 使用的
case_runner/auto_batch 路径未改动，这次完整重跑确认没有回归。
