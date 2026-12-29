# 6 case 完整回归（Round 22：远端临时文件清理与 httpd args fallback 后）

日期：2026-12-29。

Round 34 修复了 `new_firmware_pipeline` 的远端 adapter/result 临时文件清理
与空写入快速失败，并在 `repair_loop` 增加裸 `httpd` 的 `-h/-p` 回退。按顺序
完整重跑 6 case：

| case | 实测 / tested truth | 漏报 | 耗时 |
|---|---:|---|---:|
| D-Link DIR-615 C2 | 2/2 | — | 21.3s |
| D-Link R32 | 3/3 | — | 20.0s |
| D-Link M60 A1 1.12.B01 | 3/3 | — | 10.9s |
| D-Link DIR-816L 2.06.B01 | 5/6 | `sub_40f700` | 196.5s |
| Edimax BR-6478AC V2 | 6/6 | — | 525.0s |
| D-Link M32 A1 1.11B02 | 2/2 | — | 3.6s |

合计 **21/22 = 95.5%**，6 个 `case_runner` 全部 `rc=0`。DIR-816L 仍只漏
`sub_40f700`；Edimax 仍为 6/6，带 26 个 truth 之外的 tool-only 函数，没有
增加 truth 漏报。与 Round 21 一致。

本轮改动只影响 `new_firmware_pipeline` 与 `repair_loop`；case_runner/
auto_batch 路径不变，完整回归仍保持 21/22。

## 验证

- 6 个 `case_runner` 全部 `rc=0`
- 结束后无残留 80 监听，也无残留 qemu/case_runner 进程
- 全量测试：**Ran 765 tests / OK (skipped=4)**（设置
  `MANGO_AC20_BINARY` 运行 MIPS harvester 检查；未设置时 skipped=5）

## 证据

- `docs/evidence/2026-12-29-six-case-regression-round22/results/*.json`
- `docs/evidence/2026-12-29-six-case-regression-round22/logs/*.log`
- `docs/evidence/2026-12-29-six-case-regression-round22/rc.txt`
- `docs/evidence/2026-12-29-six-case-regression-round22/run.log`
- `docs/evidence/2026-12-29-six-case-regression-round22/full-test.log`
