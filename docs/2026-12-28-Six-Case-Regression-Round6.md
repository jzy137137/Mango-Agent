# 6 case 回归（Round 6：validator + case runner 修复后）

日期：2026-12-28。

## 结果

| case | 实测 / tested truth | 漏报 | 耗时 |
|---|---:|---|---:|
| D-Link DIR-615 C2 | 2/2 | — | 17.3s |
| D-Link R32 | 3/3 | — | 19.5s |
| D-Link M60 | 3/3 | — | 8.6s |
| D-Link DIR-816L 2.06.B01 | 5/6 | sub_40f700（同旧 baseline） | 207.7s |
| Edimax BR-6478AC V2 | 6/6 | — | 587.6s |
| D-Link M32 | 2/2 | — | 3.2s |

合计 **21/22 = 95.5%**，与旧 baseline 一致。

- M32 的 truth 有 3 个函数，case 只覆盖 report-backed 的 2 个；`sub_423160` 未计入口径。
- 这些 case truth 只有正例 handler 集合，没有完整负例集，因此不报 precision。
- 本轮最终 6 case 结果分别来自：
  - 首轮有效结果：DIR-615、R32、M60（`six-case-regression-20261228-round6`）
  - DIR-816L 最终结果：round6f（UDP 1900 + 60s settle）
  - Edimax、M32 最终结果：round6g（Edimax → M32 顺序，验证 coverage 清理后无残留）

## 6 case 运行入口

```bash
echo 'jzy137137' | sudo -S env PYTHONPATH=/home/vboxuser/mango-agent \
  python3 -X utf8 -u -m mango.dynamic.case_runner cases/<case-id>.json
```

## 本轮相关修复

- M4 evidence validator：严格重算 dynamic verdict / counts、pipeline positive 数与
  profile/hints 元数据、truth recall/precision 口径；详见
  [M4 文档](2026-12-28-M4-Evidence-Validator.md)。
- DIR-816L case runner readiness：等待 TCP 80/49152 + UDP 1900 后再 settle 60s；
  boot 失败也清理进程组与全部 mips-binfmt，避免污染下一 case。
- coverage 运行结束清理 daemonize/reparent 的 guest 进程，修掉 Edimax 残留
  `webs` 占 80 导致 M32 请求打到 Edimax、出现 400 的污染；详见
  [case runner 修复文档](2026-12-28-Case-Runner-Readiness-And-Coverage-Cleanup.md)。

## 验证

- 全量单测：**678 passed / 4 skipped**（`runs/unittest-round6-final-full.txt`）
- case_runner + validator + coverage targeted：24 tests pass
- 归档证据：
  - `docs/evidence/2026-12-28-six-case-regression-round6/results/*.json`
  - `docs/evidence/2026-12-28-six-case-regression-round6/logs/*.log`
  - `docs/evidence/2026-12-28-case-runner-fix/dir816l-206-round6d-settle20.log`
  - `docs/evidence/2026-12-28-case-runner-fix/dir816l-206-round6e-udp10s.log`
