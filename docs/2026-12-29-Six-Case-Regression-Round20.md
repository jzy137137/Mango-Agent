# 6 case 完整回归（Round 20：Round 28 helper caller endpoint 后）

日期：2026-12-29。

Round 28 增加 firmware-wide endpoint 聚合、helper caller→handler 传播与
`include_filtered` 动态队列，并在 new-firmware 主循环中于 `dynamic_crash`
结果后强制重启服务。按顺序完整重跑 6 case：

| case | 实测 / tested truth | 漏报 | 耗时 |
|---|---:|---|---:|
| D-Link DIR-615 C2 | 2/2 | — | 15.3s |
| D-Link R32 | 3/3 | — | 20.3s |
| D-Link M60 A1 1.12.B01 | 3/3 | — | 9.5s |
| D-Link DIR-816L 2.06.B01 | 5/6 | `sub_40f700` | 203.0s |
| Edimax BR-6478AC V2 | 6/6 | — | 525.2s |
| D-Link M32 A1 1.11B02 | 2/2 | — | 3.6s |

合计 **21/22 = 95.5%**，6 个 `case_runner` 全部 `rc=0`。DIR-816L 仍只漏
`sub_40f700`；Edimax 仍有 26 个 truth 之外的 tool-only 函数，没有增加 truth
漏报。Round 19（Round 27 代码）同样为 21/22，本轮无回退。

本轮 6 case 的 report 集没有 `dynamic_queue` 为空但仍有 kept 链的 report，
因此 helper caller 候选不会触发；`previous_crash` 强制重启只在
`new_firmware_runner` 主循环中，case_runner 不使用。

## 验证

- 6 个 `case_runner` 全部 `rc=0`
- 结束后无残留 80 监听，也无残留 qemu/case_runner 进程
- 全量测试：**759 passed / 4 skipped**（Round 28 代码，见
  `docs/evidence/2026-12-29-ac20-helper-caller-endpoint-v31/full-test.log`）

## 证据

- `docs/evidence/2026-12-29-six-case-regression-round20/results/*.json`
- `docs/evidence/2026-12-29-six-case-regression-round20/logs/*.log`
- `docs/evidence/2026-12-29-six-case-regression-round20/rc.txt`
- `docs/evidence/2026-12-29-six-case-regression-round20/run.log`
- `docs/evidence/2026-12-29-six-case-regression-round20/full-test.log`
