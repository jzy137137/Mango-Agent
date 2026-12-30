# 6 case 最终回归（Round 25，非 strict）

日期：2026-12-30。使用最终代码在 VM 上串行运行 6 个既有 case，进行了两次完整
运行和一次 DIR-816L 单 case 重跑：

- **第一次完整运行：16/22**；DIR-816L 0/6（全部 dynamic control 为
  `no-listener`）。清理后单独重跑 DIR-816L 得 5/6，按单 case 重跑合并为 21/22，
  但不是一次连续运行；
- **第二次完整串行运行（同步最终代码并清理后）：21/22（95.45%）**；6 个 case
  均在本轮首轮完成，没有单 case 重跑，仅漏 `sub_40f700`。

第二次连续结果更强，但第一次 DIR-816L 失败仍是必须披露的可靠性 flake。该 6
case 路径也不是 strict profile-less benchmark。

## 第一次运行（16/22）与 DIR-816L 单 case 重跑

| case | 首轮 | 首轮后处置 | 已测 truth | 正例 | 漏报 / 备注 |
|---|---:|---:|---:|---:|---|
| D-Link DIR-615 C2 3.03RUB21beta06 | 2/2 | 首轮 2/2 | 2 | 2 | 无；`get_ping_app_stat` 未测 |
| D-Link R32 1.10B02 | 3/3 | 首轮 3/3 | 3 | 3 | 无 |
| D-Link M60 A1 1.12.B01 | 3/3 | 首轮 3/3 | 3 | 3 | 无 |
| D-Link DIR-816L 2.06.B01 | 0/6 | 独立重跑 5/6 | 6 | 5 | 漏 `sub_40f700` |
| Edimax BR-6478AC V2 v1.23 | 6/6 | 首轮 6/6 | 6 | 6 | 无 |
| D-Link M32 A1 1.11B02 | 2/2 | 首轮 2/2 | 2 | 2 | 无；`sub_423160` 未测 |
| **合计** | **16/22** | **重跑后合并 21/22** | **22** | **21** | 仅漏 `sub_40f700` |

首轮 6 个 case 的 `case_runner` 都返回 `rc=0`，但 **DIR-816L 的 0/6 不能视为
通过**：其 6 个 dynamic record 全部为 `no_positive`，每个 dynamic 的 control
都是 `no-listener`，首轮耗时 527.7s。其余 5 个 case 首轮结果正常。

## 第二次完整串行运行（一次连续 21/22）

| case | 结果 | 已测 truth | 正例 | 漏报 / 备注 | 耗时 |
|---|---:|---:|---:|---|---:|
| D-Link DIR-615 C2 3.03RUB21beta06 | 2/2 | 2 | 2 | 无；`get_ping_app_stat` 未测 | 21.4s |
| D-Link R32 1.10B02 | 3/3 | 3 | 3 | 无 | 20.3s |
| D-Link M60 A1 1.12.B01 | 3/3 | 3 | 3 | 无 | 10.4s |
| D-Link DIR-816L 2.06.B01 | 5/6 | 6 | 5 | 漏 `sub_40f700` | 147.1s |
| Edimax BR-6478AC V2 v1.23 | 6/6 | 6 | 6 | 无 | 523.2s |
| D-Link M32 A1 1.11B02 | 2/2 | 2 | 2 | 无；`sub_423160` 未测 | 3.6s |
| **合计** | **21/22（95.45%）** | **22** | **21** | 仅漏 `sub_40f700` | 连续运行 |

该轮 6 个 case 依次执行并全部 `rc=0`；DIR-816L 的 6 个 dynamic record 本轮均
正常执行（多个 crash/confirmed），未出现首轮的 control no-listener。**该汇总
不含任何 per-case retry**，对应 `second-run-summary.json`。

## DIR-816L 首轮失败与重跑

- 首轮日志显示 `external service is not listening on 192.168.0.1:80`，所有
  dynamic control 均为 `no-listener`；`auto-loop` 的清理/重试也未恢复服务。
- rcS boot 日志显示启动窗口内仍在进行按钮/GPIO 轮询并出现超时；录得的监听
  状态与动态阶段不符。按现有证据，这更像是该 case 的 boot/时序 harness 抖动，
  不是确定性的产品代码回归。
- 未修改代码；清理该 case 的残留 mounts 和 qemu 进程后，单独重跑同一个
  DIR-816L case，得到 **5/6**（仅漏 `sub_40f700`），耗时 348.6s，rc=0。
- 为定位首次失败，另做了 M60 → DIR-816L 启动探针：M60 结束后 host 端口、
  qemu 进程和 br0 状态干净；DIR-816L 在 102.1s 内 boot 完成，80/49152 和
  UDP 1900 均存在，HTTP 服务存活（`GET /` 返回 500，不是 no-listener）。
  “前一个 M60 留下同名服务”的假设未被复现。
- 首轮失败后单 case 重跑的合并结果是 21/22；第二次完整串行运行也直接得到
  21/22。**首次 DIR-816L no-listener 的具体触发条件仍未确定**，需要继续做
  重复性验证。

## 口径：非 strict

这 6 个 case 使用 `case_runner` / `auto_batch` 路径，不是本轮 ASUS 的 strict
profile-less 新 pipeline。按 case result 记录：

- DIR-615、DIR-816L、Edimax 的 dynamic record 使用 support profile：
  `dlink-dir615c2-303`、`dlink-dir816l-2.06-httpd`、
  `edimax-br6478acv2-httpd`；
- R32、M60、M32 的 record 中没有 profile 字段，但仍属于同一条 6 case
  harness 路径，不能据此给它们单独标注 strict。

## 测试与证据

- 当前测试基线（Round 39）：Windows 全量 `Ran 908 tests / OK (skipped=8)`；
  VM 全量 `Ran 908 tests / OK (skipped=2)`；本报告此前沿用 885，Round 34 为
  888，Round 35 为 894，Round 36 为 897，Round 37 为 900，Round 38 为 905，
  Round 39 新增 3 个 RPATH/probe 测试后为 908；
  - 日志：`docs/evidence/2026-12-30-ten-hour-sprint/windows-full-tests-round39.log`、
    `.../vm-full-tests-round39.log`；
- 证据目录：`docs/evidence/2026-12-30-six-case-final/`
  - `summary.json`：最终合并结果（DIR-816L 来源为 retry）；
  - `first-run-summary.json`：首轮 16/22；
  - `run.log`：首轮串行运行日志；
  - 各 case `<id>/case-result.json`、`logs/<id>.log`；
  - `retry-dir816l-206/case-result.json`、`logs/dir816l-206-retry.log`；
  - `second-run-summary.json`、`two-run-reliability.json`：连续第二次结果与
    两次运行可靠性记录；
  - `second-run/run.log`、`second-run/<id>/case-result.json`、
    `second-run/logs/<id>.log`：第二次完整串行运行；
  - 日志副本：`docs/evidence/2026-12-30-ten-hour-sprint/`。
- 启动探针证据：`docs/evidence/2026-12-30-dir816l-stability/`
  （`probe_m60_dir816l.sh`、`probe-run.log`、`dir816l-boot-probe.log`、
  `m60-before-probe.log`、`dir816l_boot_probe.py`）。

## 仍待改进

- 已取得第二次完整串行运行的连续 21/22；但首次 DIR-816L no-listener flake
  的具体触发条件仍未确定，需要稳定 boot/harness 并验证可重复性；首轮 16/22
  与后续成功运行必须同时保留；
- DIR-816L 仍漏 `sub_40f700`，需要继续做通用静态/动态增强，而不是调宽判定；
- 若要把 6 case 结论升级为 strict，需要逐 case 撤回 support profile 并重新
  验证，不能沿用本报告的 21/22 标签。

## Round 36 最终代码复验

在 guard-field corpus 与 FirmCure 内部 NVRAM 生成改动之后，用当前最终代码
再次完整串行运行 6 case（无 per-case retry）：

```text
总结果 = 21/22（95.45%）
DIR-615 = 2/2
R32     = 3/3
M60     = 3/3
DIR-816L = 5/6（仅漏 sub_40f700，171.2s）
Edimax  = 6/6
M32     = 2/2
sum(case elapsed) = 754.3s
wall elapsed = 771s
```

- 本轮 6 个 case 首轮均完成，DIR-816L 没有复现 no-listener；但历史首轮
  flake 仍未定位根因，继续保留披露；
- DIR-615、DIR-816L、Edimax 仍使用 support profile，因此仍是 **非 strict**；
- 结果是 discovery/recall-on-tested-truth 记录，不是新增 truth 或 precision；
- 证据：`docs/evidence/2026-12-30-six-case-round36/`
  （`summary.json`、`launch.log`、各 case `case-result.json` 与 `logs/`）。

## Round 39 最终代码复验

在 edge coverage、Firmwell ELF/RPATH 依赖改动之后，用当前最终代码再次完整
串行运行 6 case（无 per-case retry）：

```text
总结果 = 21/22（95.45%）
DIR-615 2/2、R32 3/3、M60 3/3、DIR-816L 5/6、Edimax 6/6、M32 2/2
DIR-816L 153.9s、Edimax 589.8s
sum(case elapsed) = 801.2s，wall = 802s
```

- 仅漏 `sub_40f700`；DIR-816L 本轮未复现 no-listener，历史首次 flake 仍未
  定位根因；
- DIR-615、DIR-816L、Edimax 仍使用 support profile，因此仍是非 strict；
- 证据：`docs/evidence/2026-12-30-six-case-round39/`。
