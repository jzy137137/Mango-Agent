# 6 case 完整回归（Round 17：Round 25 `auth-required` 分类后）

日期：2026-12-28。

Round 25 增加 HTTP 登录重定向 / 401 / 403 的 `auth-required` 行状态，并让
链级结论落为 `dynamic_unverified`。按顺序完整重跑 6 case：

| case | 实测 / tested truth | 漏报 | 耗时 |
|---|---:|---|---:|
| D-Link DIR-615 C2 | 2/2 | — | 17.1s |
| D-Link R32 | 3/3 | — | 21.0s |
| D-Link M60 A1 1.12.B01 | 3/3 | — | 11.7s |
| D-Link DIR-816L 2.06.B01 | 5/6 | `sub_40f700` | 306.8s |
| Edimax BR-6478AC V2 | 6/6 | — | 580.4s |
| D-Link M32 A1 1.11B02 | 2/2 | — | 5.8s |

合计 **21/22 = 95.5%**，与基线一致。

DIR-816L 仍只漏 `sub_40f700`。M60 本轮首次运行即 3/3；Edimax 仍为 6/6，
耗时高于上一轮的 526.1s，但没有新增漏报或回归。

## 验证

- 6 个 `case_runner` 全部 `rc=0`
- 结束后无残留 80 监听，也无残留 qemu/case_runner 进程
- 全量测试：**745 passed / 4 skipped**
- `auth-required` 只把可确认的登录页重定向 / 401 / 403 从 `no-crash`
  改写为未验证；正向崩溃计数与 truth 命中数保持不变

## 证据

- `docs/evidence/2026-12-28-six-case-regression-round17/results/*.json`
- `docs/evidence/2026-12-28-six-case-regression-round17/logs/*.log`
- `docs/evidence/2026-12-28-six-case-regression-round17/rc.txt`
- `docs/evidence/2026-12-28-six-case-regression-round17/run.log`
- `docs/evidence/2026-12-28-six-case-regression-round17/full-test.log`
