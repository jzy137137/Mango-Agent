# AC15 完整 local pipeline：逐 report 重启验证与 runtime 审计（Round 21）

日期：2026-12-30。Round 20 修复了 local `run_new_firmware_with_repair` 动态
循环缺少逐 report 服务重启的问题；本轮用修复后的代码，从新的 discovery 开始
重新运行完整 `run_local_pipeline`，同时把 runtime assistance 写入产品结果、
run_conditions 和证据校验器。

> 后续更新（Round 22）：已修复同一 report 内后续 chain 的服务生命周期。用本轮
> accepted adapter 与 32 reports 做动态 A/B，19 次重启（12 report + 7 chain）
> 全部 executed，238/238 请求 identity verified，5 条 false 降为 0；12 个
> positive 不变，chain unverified 7→0、crash 12→18。见
> `docs/2026-12-30-AC15-Chain-Restart-Fix.md`。

## 配置

- rootfs：`/home/vboxuser/ac15-rootfs-clean-round39` 的独立副本（源 rootfs
  未被修改，`/bin/httpd` SHA-256
  `e9d1b92527c57f24d141fa10a7377237de66a9c4f9c1b83223adfa8f1f1db11d`）；
- reports：`ac15-auto-batch-full/reports` 的副本，35 个 report、32 个
  dynamic queue；运行前删除旧动态产物；
- binary：副本内 `/bin/httpd`；arch `armel`；host `192.168.0.1`，port 80；
- model：`config.hybrid-deepseek.json` 中的 DeepSeek，真实 API 调用；key 仅通过
  stdin 进入进程环境，不写入配置或日志；
- `MANGO_PROBE_ASSET_ROOTS=/home/vboxuser/ac15-shim-assets`；
- `use_support_profile=false`、`use_runtime_profiles=false`、
  `auto_hints_enabled=false`、`hints=[]`；
- `coverage_feedback=false`、`init_runtime_probe=false`、
  `firmagent_assist=false`；
- `service_identity_record=true`、`service_identity_gate=false`；
- 运行代码包含 Round 20 的逐 report 重启修复，以及本轮的 runtime assistance
  审计字段。

## 结果

```text
stage = dynamic_done
status = dynamic_done
records = 32
positive_count = 12
service_restart_count = 12
elapsed_s = 1380.6 (pipeline)
```

12 个 positive：

```text
formSetSpeedWan
setSmartPowerManagement
GetParentControlInfo
saveParentControlInfo
fromDhcpListClient
formSetPPTPUserList
fromAdvSetLanip
formSetVirtualSer
fromSetRouteStatic
addWifiMacFilter
formWifiWpsOOB
formExpandDlnaFile
```

12 次重启的 `before_folder`：

```text
C0029-a0 C0079-a0 C0122-a0 C0124-a0 C0126-a0 C0179-a0
C0200-a0 C0224-a0 C0231-a0 C0273-a0 C0295-a0 C0300-a0
```

所有 12 次重启均为：

```text
status = executed
ok = true
service_identity.verified = true
```

说明逐 report 服务重启在真实完整 pipeline 中生效；这是 Round 19 的
0 次重启 / 1 positive 与 Round 20 的直接 accepted-adapter 验证之后的
端到端确认。

## 修复序列与 accepted adapter

```text
attempt 1: mango-http-bootstrap-auth
  -> 确定性 runtime asset 干预：复制 libnvram_shim.so 与 /dev/nvram，
     给 httpd 合并 QEMU_SET_ENV=LD_PRELOAD=/lib/libnvram_shim.so
attempt 2: mango-http-bootstrap-auth
  -> LLM multi-point repair: actions, probe
attempt 3: mango-http-bootstrap-auth
  -> AutoRepairLoop: accepted
```

`runtime_repair`：`status=accepted`、`rounds=3`、`elapsed_s=32.2`。

最终 accepted adapter 还包含 qemu-arm-static 安装、shim/NVRAM 复制、
cfmd/httpd 的 `LD_PRELOAD`，以及 httpd 的
`PATH=/sbin:/bin:/usr/sbin:/usr/bin/`。与 Round 19 的 accepted adapter
相比，本轮新 discovery/LLM 结果额外显式安装了 qemu 并给 httpd 增加了 PATH；
12 positive 与 Round 20 的 8 positive 不是同一 adapter 的直接复现对比。

## 动态结果

链级 verdict：

```text
dynamic_confirmed = 0
dynamic_crash = 12
dynamic_unverified = 7
dynamic_no_crash = 35
```

请求行：

```text
rows = 224
no-crash = 205
crash = 12
no-listener = 4
env-broken = 3
```

请求级 service identity：

```text
with_identity = 224
verified_true = 219
verified_false = 5
verified_unknown = 0
```

5 条 `verified=false` 的请求行发生在**同一 report 内、前面某个 chain 已使
服务崩溃之后的后续 chain**：4 条 no-listener、1 条 env-broken。服务在下一个
report 前会按 Round 20 的修复重启，但同一个 report 内的后续 chain 目前不会
触发重启，因此这 5 条请求看到的是已死亡的服务。这说明逐 report 生命周期
已修复，但逐 chain 服务生命周期仍是缺口；已记录为下一轮通用修复项。

## runtime assistance 审计

本轮没有使用 support profile、runtime profile 或 auto hints，因此
`profile_assisted=false`、`support_profile_used=false`、
`runtime_profiles_used=0`、`auto_hints_used=false`。

产品结果现在自动记录：

```text
pipeline.runtime_assisted = true
pipeline.runtime_assistance.source = accepted_adapter
pipeline.runtime_assistance.assets =
  /home/vboxuser/ac15-shim-assets/libnvram_shim.so -> /lib/libnvram_shim.so
  /home/vboxuser/ac15-shim-assets/nvram -> /dev/nvram
pipeline.runtime_assistance.env_overrides =
  /bin/cfmd  QEMU_SET_ENV=LD_PRELOAD=/lib/libnvram_shim.so
  /bin/httpd QEMU_SET_ENV=LD_PRELOAD=/lib/libnvram_shim.so
```

检测规则只把**非 qemu 的 host 文件复制**以及显式 `LD_PRELOAD`（直接或经
`QEMU_SET_ENV`）计为 runtime assistance；qemu-user emulator 复制、
PATH/LD_LIBRARY_PATH 等普通加载环境不计入，避免把普通 strict adapter 误标。

`run_conditions.canonical.inputs.runtime_assisted=true`；
`run_conditions.missing=["runtime.qemu_versions"]`，digest
`b043e53eb75e87f62fa1f895ddd8cd8932fc50e9e0a680eb92da46303197e628`，
因此仍不能判为 `same_verified`。

证据校验器：

```text
validate_pipeline_result: ok=true, errors=0, warnings=1
checked.profile_assisted=false
checked.runtime_assisted=true
checked.blind_evidence=false
warning: runtime-assisted host assets or LD_PRELOAD were used;
         this is not a runtime-independent run
```

`blind_evidence` 现在同时排除 runtime-assisted，避免把
`blind_evidence=true` 误读为严格运行。整体标签仍是
**runtime-assisted**，不是 strict profile-less。

## truth 上下文

`data/truth-ac15.json` 仅作上下文对照：

```text
truth_total = 35
truth_tested = 32
found = 12
missed = 20
untested = 3 (formQuickIndex, formSetSafeWanWebMan, fromWizardHandle)
recall on tested = 0.375
positive functions not in truth = []
precision = null
```

这不是 strict benchmark 结果，也不是最终的新固件只读验收；precision 仍缺负例
truth。

## 测试

- Windows 全量：`Ran 867 tests / OK (skipped=8)`；
- VM POSIX 定向（同一组 14 个模块）：`Ran 178 tests / OK`；
- VM `tests.test_evidence_validator`：`Ran 18 tests / OK`；
- 新增 runtime assistance 单测覆盖：
  - qemu 复制与 PATH/LD_LIBRARY_PATH 不标 runtime-assisted；
  - 非 qemu host asset 与 `QEMU_SET_ENV=LD_PRELOAD=...` 标为 runtime-assisted；
  - pipeline metadata、run_conditions digest、validator warning 与
    `blind_evidence` 联动。

## 清理

VM 的 run rootfs、reports、输出、临时脚本、配置、结果副本和 reports 归档
已删除；qemu/cfmd/httpd 无残留，端口 80 无 listener，run 目录 mount 已卸载。
源 AC15 rootfs 的 `/bin/httpd` 哈希未变，且没有新增 shim/NVRAM 文件。
证据文件未出现 API key 或 Bearer token。

## 下一步

1. 在 dynamic chain 边界加入服务健康检查/重启回调，修复同一 report 内
   crash 后后续 chain 的 no-listener（本轮观察到 5 条 identity false 行）；
2. 用逐 chain 修复后的代码再次跑 AC15 完整 local pipeline，比较 unverified
   与 positive；
3. 继续推进最终 strict profile-less 新固件只读验收；
4. 最终前重跑 6 case（最近真实结果仍 Round 12 的 21/22）。

## 证据

- `docs/evidence/2026-12-30-ac15-full-pipeline-v2/summary.json`
- `docs/evidence/2026-12-30-ac15-full-pipeline-v2/result-full.json`
- `docs/evidence/2026-12-30-ac15-full-pipeline-v2/out/result.json`
- `docs/evidence/2026-12-30-ac15-full-pipeline-v2/out/accepted-adapter.json`
- `docs/evidence/2026-12-30-ac15-full-pipeline-v2/pipeline.log`
- `docs/evidence/2026-12-30-ac15-full-pipeline-v2/receipts.json`
- `docs/evidence/2026-12-30-ac15-full-pipeline-v2/rows.json`
- `docs/evidence/2026-12-30-ac15-full-pipeline-v2/truth-comparison.json`
- `docs/evidence/2026-12-30-ac15-full-pipeline-v2/validation.json`
- `docs/evidence/2026-12-30-ac15-full-pipeline-v2/ac15_full_pipeline_v2_test.py`
- `docs/evidence/2026-12-30-ac15-full-pipeline-v2/windows-full-test.log`
- `docs/evidence/2026-12-30-ac15-full-pipeline-v2/windows-targeted-tests.log`
- `docs/evidence/2026-12-30-ac15-full-pipeline-v2/vm-targeted-tests.log`
- `docs/evidence/2026-12-30-ac15-full-pipeline-v2/vm-validator-tests.log`
- `docs/evidence/2026-12-30-ac15-full-pipeline-v2/reports.tar.gz`（本地归档，
  `.gitignore` 忽略）
