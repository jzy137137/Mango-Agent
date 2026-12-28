# 6 case 完整回归（Round 14：Round 22 auth pre-request scope 后）

日期：2026-12-28。

Round 22 修改了 `dynamic_pre_requests` 的 `scope`、accepted adapter auth
pre-request 的生命周期（`chain`）以及 `dynamic_runner` 的 per-payload 逻辑。
按顺序完整重跑 6 case：

| case | 实测 / tested truth | 漏报 | 耗时 |
|---|---:|---|---:|
| D-Link DIR-615 C2 | 2/2 | — | 15.4s |
| D-Link R32 | 3/3 | — | 19.8s |
| D-Link M60 A1 1.12.B01 | 3/3 | — | 10.8s |
| D-Link DIR-816L 2.06.B01 | 5/6 | `sub_40f700` | 144.5s |
| Edimax BR-6478AC V2 | 6/6 | — | 589.5s |
| D-Link M32 A1 1.11B02 | 2/2 | — | 3.1s |

合计 **21/22 = 95.5%**。

本轮 M60 随机链一次通过（3/3，10.8s）；Round 21 首跑的 M60 波动仍未修复
（属于随机 DHMAPI key stream/前缀探索，见 Round 13 文档），但本轮完整回归
没有复现。

## 验证

- 6 个 `case_runner` 全部 `rc=0`
- 结束后无残留 80 监听或 qemu/case_runner 进程
- 全量测试：**737 passed / 4 skipped**
- 代码改动只把 accepted adapter auth 序列标为 `scope=chain`；手工/recipe
  pre-request 仍为默认 `per_request`，case_runner 既有路径不受影响

## 证据

- `docs/evidence/2026-12-28-six-case-regression-round14/results/*.json`
- `docs/evidence/2026-12-28-six-case-regression-round14/logs/*.log`
- `docs/evidence/2026-12-28-six-case-regression-round14/rc.txt`
