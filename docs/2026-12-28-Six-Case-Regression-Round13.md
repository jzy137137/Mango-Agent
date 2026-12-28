# 6 case 完整回归（Round 13：Round 21 JS 登录/repair 改动后）

日期：2026-12-28。

Round 21 修改了 discovery 的 JS 登录请求线索提取、`AdapterComposer` 输出预算
和 `AutoRepairLoop` 的登录 guard/fallback。为确认既有动态基线，本轮按顺序完整
重跑 6 case。

## 完整首跑结果

| case | 首跑实测 / tested truth | 漏报 | 耗时 |
|---|---:|---|---:|
| D-Link DIR-615 C2 | 2/2 | — | 15.6s |
| D-Link R32 | 3/3 | — | 20.1s |
| D-Link M60 A1 1.12.B01 | **2/3** | `sub_9af70` | 9.7s |
| D-Link DIR-816L 2.06.B01 | 5/6 | `sub_40f700` | 147.3s |
| Edimax BR-6478AC V2 | 6/6 | — | 527.2s |
| D-Link M32 | 2/2 | — | 3.5s |

完整首跑合计 **20/22**。6 个 `case_runner` 全部 `rc=0`，结束后无残留 80
监听或 qemu/case_runner 进程。

## M60 波动与单独重跑

M60 首跑的 `sub_9af70` DHMAPI 链使用随机挑战/key stream：

- 首跑 IV `0F466C6A...`，`GetUplinkInterface` 在 prefix=4 命中但没有 crash，
  `sub_9af70` 判为 no-crash；
- 同一 case 立刻单独重跑，IV `5B41DD4E...`，最终 prefix 命中后触发 crash，
  **3/3，9.6s**。

M60 case 走 `m60_harness`；`case_runner` 的这条路径不经过 Round 21 修改的
discovery/composer/repair 代码。因此这是 M60 自身随机链/前缀探索的波动，
不是 Round 21 代码路径回归，但会影响单次完整回归的稳定计数。

按最新单 case 结果合并：

| case | 最新实测 / tested truth |
|---|---:|
| DIR-615 | 2/2 |
| R32 | 3/3 |
| M60（重跑） | 3/3 |
| DIR-816L | 5/6 |
| Edimax | 6/6 |
| M32 | 2/2 |
| **合计** | **21/22 = 95.5%** |

## 验证

- 全量测试：**734 passed / 4 skipped**
- 6 个首跑 case 全部 `rc=0`
- M60 重跑 `rc=0`，3/3
- 首跑后无残留 80 监听或 qemu/case_runner；M60 重跑后同样无残留
- 唯一丢失仍是 DIR-816L 的 `sub_40f700`（除 M60 首跑波动外）

## 证据

- `docs/evidence/2026-12-28-six-case-regression-round13/logs/*.log`
  - 含首跑 M60 的 2/3 日志
- `docs/evidence/2026-12-28-six-case-regression-round13/results/*.json`
  - 五个稳定 case 的首跑结果
- `docs/evidence/2026-12-28-six-case-regression-round13/m60-rerun.log`
- `docs/evidence/2026-12-28-six-case-regression-round13/m60-rerun-result.json`
- `docs/evidence/2026-12-28-six-case-regression-round13/rc.txt`
