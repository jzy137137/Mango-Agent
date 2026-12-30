# AC15 完整 pipeline：runtime-assisted accepted → dynamic（Round 19）

日期：2026-12-30。前几轮分别验证了 NVRAM 依赖、确定性 runtime asset 注入、
自动接受和 live dynamic；这一轮首次从**新的 discovery/composer** 开始，用真实
LLM 跑完整 `run_local_pipeline`。

> 后续更新（Round 20）：已修复 local `run_new_firmware_with_repair` 动态循环
> 缺少逐 report 服务重启的问题。用本轮 accepted adapter 直接重跑 32 个 reports
> 后得到 32 records / 8 positive、8 次重启均 executed、140/140 请求 identity
> verified；仍是 runtime-assisted，不是 strict。见
> `docs/2026-12-30-Local-Pipeline-Restart-Fix.md`。
>
> 后续更新（Round 21）：用修复后的代码从 discovery 再次完整运行 local
> pipeline，真实 LLM 修复 3 轮 accepted 后得到 32 records / 12 positive、
> 12 次重启均 executed；产品结果与 run_conditions 已自动标记
> `runtime_assisted=true`。当时同一 report 内后续 chain 的 no-listener 仍待修复。
> 见 `docs/2026-12-30-AC15-Full-Pipeline-Restart-Verified.md`。
>
> 后续更新（Round 22）：逐 chain 服务重启已修复；同一 accepted adapter 的动态
> A/B 得到 19 次重启（12 report + 7 chain）全部 executed、238/238 identity
> verified、5 条 false 降为 0；12 个 positive 不变。见
> `docs/2026-12-30-AC15-Chain-Restart-Fix.md`。

## 配置

- rootfs：`/home/vboxuser/ac15-rootfs-clean-round39` 的独立副本；
- binary：副本内 `/bin/httpd`；
- reports：`ac15-auto-batch-full/reports` 的副本，删除旧动态产物；
- model：`config.hybrid-deepseek.json` 中的 DeepSeek 配置，真实 API 调用，
  key 仅通过 stdin 进入进程环境，不写入配置或日志；
- `MANGO_PROBE_ASSET_ROOTS=/home/vboxuser/ac15-shim-assets`；
- `use_support_profile=false`、`use_runtime_profiles=false`、
  `auto_hints_enabled=false`、`hints=[]`；
- `coverage_feedback=false`、`init_runtime_probe=false`、
  `firmagent_assist=false`；
- `service_identity_record=true`、`service_identity_gate=false`；
- 真实 DeepSeek assistant/discovery 在 VM 上通过 NAT 网络调用。

## 结果

```text
stage = dynamic_done
status = dynamic_done
elapsed_s = 739.0 (pipeline)
records = 32
positive records = 1
positive function = setSmartPowerManagement
pipeline.mode = local
pipeline.profile_assisted = false
pipeline.support_profile_used = false
pipeline.runtime_profiles_used = 0
pipeline.auto_hints_used = false
dynamic_support_profile_enabled = false
dynamic_profiles_used = []
run_conditions.missing = ["runtime.qemu_versions"]
```

因此它是 profile-less 的静态/动态配置，但**不是 strict**：运行依赖 runtime
asset roots 中的 Tenda NVRAM shim 和非空 NVRAM 数据，所以整体标签为
**runtime-assisted**。结果 wrapper 写了 `runtime_assisted=true`；原始
`out/result.json` 的 pipeline metadata 本身只记录 profile 状态。

## 真实 LLM 修复序列

`pipeline.log`：

```text
[repair-loop] attempt 1: mango-http-bootstrap-auth
[repair-loop] deterministic runtime assets:
  asset_copies = libnvram_shim.so + /dev/nvram
  env_updates = []
[repair-loop] attempt 2
[repair-loop] multi-point repair: actions, probe
[repair-loop] attempt 3
[repair-loop] multi-point repair: actions
[repair-loop] attempt 4
[new-firmware] AutoRepairLoop: accepted
```

最终 accepted adapter 包含：

- `/qemu-arm-static` 复制；
- `libnvram_shim.so` 与 NVRAM 数据复制到 `/lib`、`/dev`；
- `/bin/cfmd` 与 `/bin/httpd` 的
  `QEMU_SET_ENV=LD_PRELOAD=/lib/libnvram_shim.so`；
- 之后正常进入 dynamic。

首轮确定性 runtime asset 注入只有 asset copies、没有 env updates；随后两个
LLM 修复轮次改变了 actions/probe。由于 VM 模式使用 `runtime_agent` 直接
调用而不是 OnlineChatClient，未产出 token ledger；本次无法给出 token 数。

## Dynamic 结果及服务重启缺口

链级汇总：

```text
dynamic_confirmed = 0
dynamic_crash = 1
dynamic_unverified = 48
dynamic_no_crash = 5
```

请求级状态：

```text
total rows = 76
no-listener = 37
no-crash = 27
auth-required = 11
crash = 1
```

service identity：

- initial/session identity：`/bin/httpd` verified=true；
- 76 条请求中 39 条带 `service_identity`，39/39 `verified=true`；
- 37 条 `no-listener` 请求没有可用的 listener 身份；
- `service_restarts = 0`。

问题定位：pipeline 的 local `run_new_firmware_with_repair` 在某个 report 崩溃后
没有像 `run_new_firmware_live` 那样在下一个 report 前重启 accepted service。
服务死亡后，后续 37 条请求变成 `no-listener`，dynamic 无法使用后续 report。
Round 18 用 `run_new_firmware_live`（有 8 次重启）在同一批 reports 上得到
32 records / 8 positive；本次完整 pipeline 只有 1 positive。这说明问题在动态
循环的服务生命周期管理，不是 accepted adapter 本身。

## Truth 对照（仅上下文）

```text
truth functions = 35
truth tested = 32
truth found = 1
truth missed = 31
truth untested = 3
runtime-assisted assisted recall on tested = 3.1%
```

该数值受服务死亡影响，不能当作 adapter 的真实检测能力，也不能算 strict
benchmark；没有负例 truth，precision 仍为 null。

## 本轮没有改变什么

- 本轮没有修改产品代码；代码仍是 Round 17 的 862/OK（skipped=8）、VM 定向
  174/OK。
- 6 case 本轮未重跑；Round 12 实测仍为 21/22。
- 本轮不是最终只读验收：发生了真实请求、崩溃和动态执行，且是 runtime-assisted。

## 下一步（Round 20）

修复 local pipeline 动态循环的 per-report 服务重启：

- 在 `run_new_firmware_with_repair` 中复用 `run_new_firmware_live` 的
  `_restart_accepted_service` 逻辑；
- 在 crash 或不可达时重启并在下一 report 前重新做 service identity；
- 用同一完整 pipeline 重跑 AC15，期望恢复 Round 18 的 8/32 positive 水平；
- 继续把 `runtime_assisted` 作为可审计字段写入结果/条件摘要。

## 证据

- `docs/evidence/2026-12-30-ac15-full-pipeline/summary.json`
- `docs/evidence/2026-12-30-ac15-full-pipeline/result-full.json`
- `docs/evidence/2026-12-30-ac15-full-pipeline/pipeline.log`
- `docs/evidence/2026-12-30-ac15-full-pipeline/out/accepted-adapter.json`
- `docs/evidence/2026-12-30-ac15-full-pipeline/out/repair.json`
- `docs/evidence/2026-12-30-ac15-full-pipeline/ac15-full-pipeline-receipts.json`
- `docs/evidence/2026-12-30-ac15-full-pipeline/truth-comparison.json`
- `docs/evidence/2026-12-30-ac15-full-pipeline/ac15_full_pipeline_test.py`
- `docs/evidence/2026-12-30-ac15-full-pipeline/ac15-full-pipeline-reports.tar.gz`
  （初始运行 reports；`.gitignore` 忽略 tar.gz）
