# 6 case 完整回归（Round 11：累计改动后的验证）

日期：2026-12-28。

Round 10 之后累计加入了 proc/sys 启动前挂载、登录表单编码线索、`cmdi`
命令类别统一、静态表单 companion fields、rootfs-aware marker、精确长度
短 marker、repair fallbacks、report 间服务重启等改动。本轮按顺序完整重跑
6 case，确认 case_runner 基线没有回退。

| case | 实测 / tested truth | 漏报 | 耗时 |
|---|---:|---|---:|
| D-Link DIR-615 C2 | 2/2 | — | 17.9s |
| D-Link R32 | 3/3 | — | 20.2s |
| D-Link M60 | 3/3 | — | 11.6s |
| D-Link DIR-816L 2.06.B01 | 5/6 | `sub_40f700` | 147.9s |
| Edimax BR-6478AC V2 | 6/6 | — | 580.1s |
| D-Link M32 | 2/2 | — | 3.3s |

合计 **21/22 = 95.5%**，与 Round 10 一致。所有 case_runner 进程
`rc=0`，结束后无残留 80 监听。

## 验证

- 6 case：**21/22 = 95.5%**
- 全量测试：**723 passed / 4 skipped**
- M32 case 仍只有 2 个 tested truth（`sub_423160` 是 scenario-only，未在
  report 队列）；DIR-816L 仍仅漏 `sub_40f700`。
- 本轮没有新增功能代码；这是对 Round 10 之后累计改动的完整回归与口径确认。

## 证据

- `docs/evidence/2026-12-28-six-case-regression-round11/`
  - `results/*.json`
  - `logs/*.log`
  - `rc.txt`
