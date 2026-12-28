# 6 case 完整回归（Round 16：Round 24 JS page schema/helper precondition 后）

日期：2026-12-28。

Round 24 修改了 `page_endpoint_analysis` 的 JS page schema 提取、
`poc_build` 的 helper-token 页面字段补齐，以及 `dynamic_runner` 的
page_fields 传递。按顺序完整重跑 6 case：

| case | 实测 / tested truth | 漏报 | 耗时 |
|---|---:|---|---:|
| D-Link DIR-615 C2 | 2/2 | — | 16.4s |
| D-Link R32 | 3/3 | — | 19.9s |
| D-Link M60 A1 1.12.B01 | 3/3 | — | 12.3s |
| D-Link DIR-816L 2.06.B01 | 5/6 | `sub_40f700` | 226.5s |
| Edimax BR-6478AC V2 | 6/6 | — | 526.1s |
| D-Link M32 A1 1.11B02 | 2/2 | — | 3.3s |

合计 **21/22 = 95.5%**，与基线一致。

DIR-816L 仍只漏 `sub_40f700`，耗时 226.5s（与 Round 15 的 235.6s 接近）；
本轮 coverage-feedback 报告有 89 个新 PC，但没有新增漏报或回归。

## 验证

- 6 个 `case_runner` 全部 `rc=0`
- 结束后无残留 80 监听或 qemu/case_runner
- 全量测试：**741 passed / 4 skipped**
- JS page schema/helper 补齐只对存在 `page_fields` 和匹配 helper token 的
  链生效，且只补 missing 字段，不改变普通 bof/fmt/命令链

## 证据

- `docs/evidence/2026-12-28-six-case-regression-round16/results/*.json`
- `docs/evidence/2026-12-28-six-case-regression-round16/logs/*.log`
- `docs/evidence/2026-12-28-six-case-regression-round16/rc.txt`
