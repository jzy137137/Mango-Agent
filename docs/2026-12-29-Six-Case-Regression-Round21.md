# 6 case 完整回归（Round 21：Round 29 caller 字段采集与 sscanf 控制字符修复后）

日期：2026-12-29。

Round 29 增加 MIPS32 caller 字段采集（capstone 可选依赖）与
`_delimited_guard` 的控制字符/宽度/scan-set 解析修复。按顺序完整重跑 6 case：

| case | 实测 / tested truth | 漏报 | 耗时 |
|---|---:|---|---:|
| D-Link DIR-615 C2 | 2/2 | — | 19.1s |
| D-Link R32 | 3/3 | — | 20.2s |
| D-Link M60 A1 1.12.B01 | 3/3 | — | 11.1s |
| D-Link DIR-816L 2.06.B01 | 5/6 | `sub_40f700` | 201.2s |
| Edimax BR-6478AC V2 | 6/6 | — | 524.8s |
| D-Link M32 A1 1.11B02 | 2/2 | — | 3.6s |

合计 **21/22 = 95.5%**，6 个 `case_runner` 全部 `rc=0`。DIR-816L 仍只漏
`sub_40f700`；Edimax 仍有 26 个 truth 之外的 tool-only 函数，没有增加 truth
漏报。Round 20（Round 28 代码）同样为 21/22，本轮无回退。

本轮 6 case 的 report 集没有 helper caller 候选，因此 binary caller 字段
采集不会触发；`_delimited_guard` 的控制字符修复覆盖了 6 case 的 sscanf
格式解析，重跑结果与上一轮一致。

## 验证

- 6 个 `case_runner` 全部 `rc=0`
- 结束后无残留 80 监听，也无残留 qemu/case_runner 进程
- 全量测试：**Ran 762 tests / OK (skipped=4)**（设置
  `MANGO_AC20_BINARY` 运行 MIPS harvester 检查；未设置时 skipped=5，其余
  相同）

## 证据

- `docs/evidence/2026-12-29-six-case-regression-round21/results/*.json`
- `docs/evidence/2026-12-29-six-case-regression-round21/logs/*.log`
- `docs/evidence/2026-12-29-six-case-regression-round21/rc.txt`
- `docs/evidence/2026-12-29-six-case-regression-round21/run.log`
- `docs/evidence/2026-12-29-six-case-regression-round21/full-test.log`
