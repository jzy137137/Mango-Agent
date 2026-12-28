# 6 case 回归（Round 10：ServiceSession cookie jar + auth pre-requests）

日期：2026-12-28。

本轮因为改了 `dynamic_runner` 的 cookie 处理与 accepted-adapter auth pre-requests，
按顺序完整重跑 6 case：

| case | 实测 / tested truth | 漏报 | 耗时 |
|---|---:|---|---:|
| D-Link DIR-615 C2 | 2/2 | — | 14.9s |
| D-Link R32 | 3/3 | — | 19.8s |
| D-Link M60 | 3/3 | — | 11.4s |
| D-Link DIR-816L 2.06.B01 | 5/6 | sub_40F700 | 203.5s |
| Edimax BR-6478AC V2 | 6/6 | — | 577.1s |
| D-Link M32 | 2/2 | — | 3.1s |

合计 **21/22 = 95.5%**，与旧 baseline 一致；结束后无残留 80 监听。

证据：

- `docs/evidence/2026-12-28-six-case-regression-round10/results/*.json`
- `docs/evidence/2026-12-28-six-case-regression-round10/logs/*.log`

本轮代码改动没有改变 6 case 的 status 口径；回归确认新的 cookie jar
（如 HTTP 响应带 Set-Cookie）没有影响既有 case。
