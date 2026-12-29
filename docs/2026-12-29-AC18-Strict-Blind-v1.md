# Tenda AC18 strict profile-less v1：36 队列完整跑通（历史记录，已撤回）

日期：2026-12-29。

> **审计更正**：本页 v3 的 7/32 **不是有效 strict 结果**。虽然 pipeline 顶层
> metadata 声称 `profile_assisted=false`，但 36 个 `auto-loop.json` 均显示动态阶段
> 匹配了 `tenda-ac18-httpd` support profile；`--no-support-profile` 当时没有传到
> `new_firmware_runner` / `auto_loop`。同时 external-service 路径跳过了 coverage。
> 本页仅保留为“错误发现过程”的历史记录，不再作为 benchmark 结果；有效替代见
> `docs/2026-12-29-AC18-TrueStrict-v1.md`，审计见
> `docs/2026-12-29-Strict-Profile-Audit-Correction.md`。

性质说明：AC18 此前做过 blind heldout（只跑了 2 个队列，且仍使用 runtime_profiles），
因此这里**不把它称为“全新型号”**。本轮新的是 strict profile-less 口径和
runtime 侧“accepted adapter 保持在线 + 全 36 个 report 队列”的完整动态验证。

## 输入

- 远端 rootfs：`/home/vboxuser/cross-fw/tenda-ac18-blind/rootfs`
- 本地 discovery rootfs：`runs/tenda-ac18-host/rootfs`
- 远端 binary：`/home/vboxuser/cross-fw/tenda-ac18-blind/rootfs/bin/httpd`
- binary SHA-256：`addecb1e2d5e7befe200b75d925c52d84f3d60db5f18c1071136648e0f70d388`
- 静态 reports：`/home/vboxuser/ac18-auto-batch/reports` 的 36 个函数副本
  - 为本次 strict 测试复制到 `/home/vboxuser/ac18-strict-v1/reports`
  - 删除旧 `dynamic.json`、`dynamic.md`，去掉 `report.json` 中旧的 `dynamic` /
    `dynamic_validation` 字段；保留 `dynamic_queue`、`keep`、`endpoints` 等静态字段
  - 未修改原始 report 目录
- truth：`data/truth-ac15.json`（Tenda AC15 的 35 个函数口径；AC18 旧文档一直用
  同一 truth 对照）
- strict 参数：

```text
--no-support-profile --no-runtime-profiles --no-auto-hints
```

- `hints.json` 为 `[]`，`hints_source=null`；`support_profile_used=false`，
  `runtime_profiles_used=0`，`profile_assisted=false`。

## 运行

命令使用 `mango.dynamic.new_firmware_pipeline` 的 SSH 模式，`--arch arm`，
`--dynamic-timeout 7200`。目录：`runs/new-firmware-pipeline-ac18-strict-v3`。

- StagedDiscovery：`service_script = etc/init.d/rcS`
- AdapterComposer / AutoRepairLoop：2 次 attempt 后 accepted
- accepted adapter 自动推导 host：`192.168.0.1:80`
- 运行结果：`dynamic_done`，36 records / 7 positive，约 2296.7 秒
- validator：`ok=true / errors=[] / warnings=[] / blind_evidence=true`
- 9 次 report 间服务重启：8 次 `executed`，1 次
  `step_failed restart_after_crash`（发生在 `fromSetIpMacBind` 前）；
  后续报告仍正常执行，没有 `env_broken`，但说明重启路径仍有稳定性余量

> v3 之前的 v2 在第 5 个队列因 cfmd 重复启动失败。修复见
> `docs/2026-12-29-External-Service-CFMD-DoubleStart-Fix.md`。v2 失败证据也保存在
> 本目录的 `v2-before-fix/`；失败轮不计作 AC18 的最终结果。

## 动态结果

7 个 positive：

| 函数 | 正向 verdict | truth |
|---|---|---|
| `GetParentControlInfo` | `dynamic_crash` | 是 |
| `formExpandDlnaFile` | `dynamic_crash` | 是 |
| `formSetIptv` | `dynamic_confirmed` | 是 |
| `formSetSambaConf` | `dynamic_crash` | 是 |
| `formWriteFacMac` | `dynamic_crash` | 是 |
| `fromNatStaticSetting` | `dynamic_crash` | 是 |
| `setSchedWifi` | `dynamic_crash` | 是 |

- 7 个 positive 全部在 truth 函数表中；truth 评分没有 unlabeled prediction。
- 其余 29 个 record 为 `no_positive`。
- 所有 report 的链级 verdict 合计：`dynamic_confirmed=1`、`dynamic_crash=6`、
  `dynamic_no_crash=42`、`dynamic_unverified=12`。
- **`no-listener` 不能当 no-crash**：`form_fast_setting_wifi_set` 与
  `setSmartPowerManagement` 的最终 control 都是 `no-listener`；两者各有 2 条链
  最终为 `dynamic_unverified`。日志显示它们在 control 为 no-crash 后，目标载荷
  触发 SIGSEGV，服务随之退出，后续 pre-request 才遇到 no-listener。它们的
  `env_broken` 均为 false。另有 7 个函数存在部分 unverified 链（含正向函数），
  unverified 链总数 12。

## truth 评分

`mango.dynamic.evidence_validator truth` 的原始输出：

- positive truth：35
- tested（有 record）：32
- tp：7
- fn：25
- recall：**0.2188**
- precision：**null**（未提供 negative truth）
- truth untested：3（`formquickindex`、`formsetsafewanwebman`、`fromwizardhandle`）

由于其中 2 个 truth 函数最终 control 为 `no-listener`，如果采用“最终 control
必须是有效服务”的严格分母，则为 30 个有效测试、recall **7/30 = 0.2333**。
本报告主口径仍保留 validator 的 7/32 = 0.2188，并把这 2 个 no-listener 单独列出；
它们既不是 no-crash，也不作为“漏洞不存在”的依据。

## 与旧 profile-assisted baseline 的对比

同一 truth（35 函数）、同一 36 个 report 的历史 auto_batch（profile-assisted，
见 `docs/2026-12-27-AC18-AutoBatch-Truth35.md`）：

- 旧：36 records / **22 positive**；tested 32 / tp 22 / recall **0.6875**
- 本轮 strict：36 records / **7 positive**；tested 32 / tp 7 / recall **0.2188**

集合关系：

- 两边共同 positive：4 个
  （`GetParentControlInfo`、`formExpandDlnaFile`、`formSetIptv`、
  `fromNatStaticSetting`）
- strict 新找到、旧 baseline 没报 positive：3 个
  （`formSetSambaConf`、`formWriteFacMac`、`setSchedWifi`）
- 旧 baseline 有、strict 没报：18 个

strict 本轮走的是外部服务 `external_service=True` 路径，跳过 coverage feedback，
每个 report 最多 6 个载荷；旧 auto_batch 使用 profile 并启用了覆盖反馈/额外
mutation 流程。因此 recall 明显低，不能只看 positive 集合就断言“工具退步”。
它同时少了 18 个旧命中、多了 3 个旧 baseline 没报的命中；本轮的 2 个 no-listener
和 12 条 unverified 也提醒 strict 实时服务路径仍不完整。任何 precision 结论仍
需要负例 truth。

## 修复与测试

- 通用修复：外部服务已有 cfmd socket 时，auto-loop 不再重复启动 cfmd；
  见 `docs/2026-12-29-External-Service-CFMD-DoubleStart-Fix.md`。
- 新增 2 个 auto-loop 单测。
- 全量测试：`Ran 770 tests / OK (skipped=4)`（设置 `MANGO_AC20_BINARY`）。
- v3 结果当前仍通过 `evidence_validator validate`，`blind_evidence=true`。

## 已知遗留

- `new_firmware_runner` 重启/退出清理只杀端口 listener，不清理遗留 cfmd；
  本轮结束手工清理了 VM 上 10 个 cfmd 进程，代码清理待后续补。
- 1 次 `restart_after_crash` 返回 `step_failed`，后续服务仍可用。应继续审查
  重启后的 socket/进程管理和超时。
- strict 实时服务路径在目标崩溃后会留下 `no-listener` 的 unverified 记录；
  目前保守地没有把“崩溃后服务消失”计入 crash，这会漏掉部分 truth 命中。
- 没有负例 truth，precision 仍为 null。

## 证据

- `docs/evidence/2026-12-29-ac18-strictblind-v1/`
  - `result.json`、`validate.json`、`truth.json`
  - `pipeline.log`、`full-test.log`
  - `accepted-adapter.json`、`discovery.json`、`proposed-adapter.json`、
    `repair.json`、`repair-ledger.json`、`staged.json`、`hints.json`
  - `dynamic-outputs.tar.gz`（36 组 `dynamic.json` + `auto-loop.json`）
  - `dynamic-audit.json`（control/no-listener/env_broken/verdict 汇总）
  - `comparison.json`（与旧 auto_batch 的集合对比）
  - `v2-before-fix/`（失败轮结果、远端日志、部分 reports）
