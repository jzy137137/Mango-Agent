# 6 case 完整回归（Round 15：Round 23 guard-shaped payload 后）

日期：2026-12-28。

Round 23 修改了 `poc_build` 的 guard-shaped delimited payload、sibling 字段
收集与 `dynamic_runner` 的函数字段传递。按顺序完整重跑 6 case：

| case | 实测 / tested truth | 漏报 | 耗时 |
|---|---:|---|---:|
| D-Link DIR-615 C2 | 2/2 | — | 15.3s |
| D-Link R32 | 3/3 | — | 19.8s |
| D-Link M60 A1 1.12.B01 | 3/3 | — | 10.5s |
| D-Link DIR-816L 2.06.B01 | 5/6 | `sub_40f700` | 235.6s |
| Edimax BR-6478AC V2 | 6/6 | — | 523.3s |
| D-Link M32 A1 1.11B02 | 2/2 | — | 3.2s |

合计 **21/22 = 95.5%**，与基线一致。

说明：DIR-816L 本轮耗时从 Round 14 的 144.5s 增加到 235.6s，但 verdict
集合不变（仍只漏 `sub_40f700`）；其余 case 耗时接近基线。没有新增漏报。

## 验证

- 6 个 `case_runner` 全部 `rc=0`
- 结束后无残留 80 监听或 qemu/case_runner
- 全量测试：**739 passed / 4 skipped**
- guard-shaped 逻辑仅对包含 `%[^X]` delimited sscanf guard 的链生效；普通
  bof/fmt/命令链与默认 pre-request 行为保持不变

## 证据

- `docs/evidence/2026-12-28-six-case-regression-round15/results/*.json`
- `docs/evidence/2026-12-28-six-case-regression-round15/logs/*.log`
- `docs/evidence/2026-12-28-six-case-regression-round15/rc.txt`
