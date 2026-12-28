# 6 case 完整回归（Round 12：Round 20 queue/endpoint 修复后）

日期：2026-12-28。

Round 20 修改了：

- `dynamic_queue` 的目标去重与有界目标优先级；
- 旧报告的 queue 自动重排；
- MIPS route-caller endpoint 推导；
- guard 多字段 source_param 提取。

为防止这些动态阶段改动破坏既有 case，本轮按顺序完整重跑 6 case。

| case | 实测 / tested truth | 漏报 | 耗时 |
|---|---:|---|---:|
| D-Link DIR-615 C2 | 2/2 | — | 15.8s |
| D-Link R32 | 3/3 | — | 20.3s |
| D-Link M60 | 3/3 | — | 11.2s |
| D-Link DIR-816L 2.06.B01 | 5/6 | `sub_40f700` | 152.7s |
| Edimax BR-6478AC V2 | 6/6 | — | 556.4s |
| D-Link M32 | 2/2 | — | 3.7s |

合计 **21/22 = 95.5%**，与 Round 10/11 基线一致。

验证：

- 6 个 `case_runner` 进程全部 `rc=0`
- 结束后无残留 80 监听，也无残留 qemu/case_runner 进程
- 全量测试：**728 passed / 4 skipped**
- M32 仍只统计 2 个 tested truth（`sub_423160` 是 scenario-only，不在
  report 队列）；DIR-816L 仍仅漏 `sub_40f700`

证据：

- `docs/evidence/2026-12-28-six-case-regression-round12/results/*.json`
- `docs/evidence/2026-12-28-six-case-regression-round12/logs/*.log`
- `docs/evidence/2026-12-28-six-case-regression-round12/rc.txt`
