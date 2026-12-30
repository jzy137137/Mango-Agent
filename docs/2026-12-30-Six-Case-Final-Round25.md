# 6 case 最终回归（Round 25，非 strict）

日期：2026-12-30。使用最终代码在 VM 上串行运行 6 个既有 case。**合并结果为
21/22（95.45%）**，但这是首轮 + DIR-816L 单 case 重跑后的合并结果，不是一次
连续 6 case 全部通过的记录；该 6 case 路径也不是 strict profile-less benchmark。

## 结果

| case | 首轮 | 最终采用 | 已测 truth | 正例 | 漏报 / 备注 |
|---|---:|---:|---:|---:|---|
| D-Link DIR-615 C2 3.03RUB21beta06 | 2/2 | 首轮 2/2 | 2 | 2 | 无；`get_ping_app_stat` 未测 |
| D-Link R32 1.10B02 | 3/3 | 首轮 3/3 | 3 | 3 | 无 |
| D-Link M60 A1 1.12.B01 | 3/3 | 首轮 3/3 | 3 | 3 | 无 |
| D-Link DIR-816L 2.06.B01 | 0/6 | 独立重跑 5/6 | 6 | 5 | 漏 `sub_40f700` |
| Edimax BR-6478AC V2 v1.23 | 6/6 | 首轮 6/6 | 6 | 6 | 无 |
| D-Link M32 A1 1.11B02 | 2/2 | 首轮 2/2 | 2 | 2 | 无；`sub_423160` 未测 |
| **合计** | **16/22** | **21/22（95.45%）** | **22** | **21** | 最终仅漏 `sub_40f700` |

首轮 6 个 case 的 `case_runner` 都返回 `rc=0`，但 **DIR-816L 的 0/6 不能视为
通过**：其 6 个 dynamic record 全部为 `no_positive`，每个 dynamic 的 control
都是 `no-listener`，首轮耗时 527.7s。其余 5 个 case 首轮结果正常。

## DIR-816L 首轮失败与重跑

- 首轮日志显示 `external service is not listening on 192.168.0.1:80`，所有
  dynamic control 均为 `no-listener`；`auto-loop` 的清理/重试也未恢复服务。
- rcS boot 日志显示启动窗口内仍在进行按钮/GPIO 轮询并出现超时；录得的监听
  状态与动态阶段不符。按现有证据，这是该 case 的 boot/时序 harness 抖动，
  不是本轮产品代码改动引入的确定性回归。
- 未修改代码；清理该 case 的残留 mounts 和 qemu 进程后，单独重跑同一个
  DIR-816L case，得到 **5/6**（仅漏 `sub_40f700`），耗时 348.6s，rc=0。
- 因此最终报告统一披露：首轮 **16/22**，DIR-816L 单 case 重跑后合并
  **21/22**；不能把它表述成“单次连续 6 case 21/22”。

## 口径：非 strict

这 6 个 case 使用 `case_runner` / `auto_batch` 路径，不是本轮 ASUS 的 strict
profile-less 新 pipeline。按 case result 记录：

- DIR-615、DIR-816L、Edimax 的 dynamic record 使用 support profile：
  `dlink-dir615c2-303`、`dlink-dir816l-2.06-httpd`、
  `edimax-br6478acv2-httpd`；
- R32、M60、M32 的 record 中没有 profile 字段，但仍属于同一条 6 case
  harness 路径，不能据此给它们单独标注 strict。

## 测试与证据

- Windows 全量：`Ran 880 tests / OK (skipped=8)`；
- VM 最终定向测试：`Ran 216 tests / OK`；
- 证据目录：`docs/evidence/2026-12-30-six-case-final/`
  - `summary.json`：最终合并结果（DIR-816L 来源为 retry）；
  - `first-run-summary.json`：首轮 16/22；
  - `run.log`：首轮串行运行日志；
  - 各 case `<id>/case-result.json`、`logs/<id>.log`；
  - `retry-dir816l-206/case-result.json`、`logs/dir816l-206-retry.log`；
  - 日志副本：`docs/evidence/2026-12-30-ten-hour-sprint/`。

## 仍待改进

- DIR-816L 的 boot/harness 时序需要稳定化，目标是获得一次连续 6 case
  21/22 的回归；首轮 16/22 与重跑事实必须同时保留；
- DIR-816L 仍漏 `sub_40f700`，需要继续做通用静态/动态增强，而不是调宽判定；
- 若要把 6 case 结论升级为 strict，需要逐 case 撤回 support profile 并重新
  验证，不能沿用本报告的 21/22 标签。
