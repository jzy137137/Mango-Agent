# 6 case 完整回归（Round 18：Round 26 直接页面字段与 sscanf 形状后）

日期：2026-12-29。

Round 26 增加直接 `$.post` 数据对象字段提取、跨链 `sscanf` 形状/前缀与非敏感
页面字段补齐。按顺序完整重跑 6 case：

| case | 实测 / tested truth | 漏报 | 耗时 |
|---|---:|---|---:|
| D-Link DIR-615 C2 | 2/2 | — | 18.9s |
| D-Link R32 | 3/3 | — | 25.2s |
| D-Link M60 A1 1.12.B01 | 3/3 | — | 25.5s |
| D-Link DIR-816L 2.06.B01 | 5/6 | `sub_40f700` | 216.9s |
| Edimax BR-6478AC V2 | 6/6 | — | 532.2s |
| D-Link M32 A1 1.11B02 | 2/2 | — | 3.6s |

合计 **21/22 = 95.5%**，与基线一致。DIR-816L 仍只漏 `sub_40f700`（同旧
baseline）；Edimax 仍为 6/6，记录中出现 26 个 truth 之外的 tool-only 函数，
没有增加 truth 漏报。

## 验证

- 6 个 `case_runner` 全部 `rc=0`
- 结束后无残留 80 监听，也无残留 qemu/case_runner 进程
- 全量测试：**747 passed / 4 skipped**（Round 26 代码；详见
  `docs/evidence/2026-12-29-six-case-regression-round18/full-test.log`）
- 本轮回归中 VM 曾在 DIR-816L 完成后重启，EDIMAX 与 M32 由远程 `nohup`
  脚本补跑，最终 `rc.txt` 与 `run.log` 均完整
- 6 case 使用的 report 集里不存在 `keep.decision=review` 且 `keep_count>0`
  的函数，因此后续 review 候选入队改动不会改变本回归的队列

## 证据

- `docs/evidence/2026-12-29-six-case-regression-round18/results/*.json`
- `docs/evidence/2026-12-29-six-case-regression-round18/logs/*.log`
- `docs/evidence/2026-12-29-six-case-regression-round18/rc.txt`
- `docs/evidence/2026-12-29-six-case-regression-round18/run.log`
- `docs/evidence/2026-12-29-six-case-regression-round18/full-test.log`
