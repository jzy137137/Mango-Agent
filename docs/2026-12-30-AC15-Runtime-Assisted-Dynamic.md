# AC15 runtime-assisted dynamic：32 reports / 8 positive（Round 18）

日期：2026-12-30。Round 17 已得到 AC15 的 runtime-assisted accepted adapter；
这一轮用它在真实固件上跑动态验证，验证启动、认证、请求、崩溃和重启链路。

> 后续更新（Round 19）：完整 local pipeline 已从 discovery/repair 自动得到
> runtime-assisted accepted，但其 dynamic 循环没有 per-report 重启服务，只得到
> 1 positive 和 37 条 no-listener；本页的 live 路径有 8 次重启，因此得到 8。见
> `docs/2026-12-30-AC15-Full-Pipeline-Runtime-Assisted.md`。

## 运行方式

- rootfs：`/home/vboxuser/ac15-rootfs-clean-round39` 的独立副本；
- adapter：Round 17 的 accepted adapter（含 NVRAM shim、NVRAM 数据拷贝和
  cfmd/httpd 的 `LD_PRELOAD`）；
- reports：`ac15-auto-batch-full/reports` 的副本，删除旧动态产物后重新运行；
- `arch=armel`，`host=192.168.0.1`，`port=80`，`max_payloads=6`，
  `timeout=4.0`，`auto_endpoint=true`；
- `use_support_profile=false`，`coverage_feedback=false`；
- `service_identity_record=true`，`service_identity_gate=false`；
- 通过 `run_new_firmware_live` 在已启动服务上运行，不是完整
  `new_firmware_pipeline`。

## 结果

```text
stage = dynamic_done
records = 32
positive records = 8
service restarts = 8
elapsed_s = 827.0
```

动态链 verdict 汇总：

```text
dynamic_confirmed = 0
dynamic_crash = 8
dynamic_unverified = 29
dynamic_no_crash = 17
```

8 个 positive records：

```text
setSmartPowerManagement
GetParentControlInfo
saveParentControlInfo
fromDhcpListClient
formSetVirtualSer
fromSetRouteStatic
formWifiWpsOOB
formExpandDlnaFile
```

动态阶段共产生 8 次 service restart；本地 listener 在重起后仍可继续验证。
`dynamic_support_profile_enabled=false`，`dynamic_profiles_used=[]`。

## Service identity 收据

- 初始 service identity：`/bin/httpd`，`verified=true`；
- dynamic session service identity：`/bin/httpd`，`verified=true`；
- 32 个 dynamic.json 共 140 条请求结果：

```text
rows = 140
with_identity = 140
verified_true = 140
verified_false = 0
verified_unknown = 0
```

这里记录的是请求级收据，不是严格 gate：本次
`service_identity_gate=false`，没有在 identity 异常时阻断请求。若 gate 打开，
行为由单元测试和 DIR-615 真实 listener 控制验证。

## Truth 对照（仅上下文）

使用 `data/truth-ac15.json`：

```text
truth functions = 35
truth tested = 32
truth positives found = 8
truth missed = 24
truth untested = 3
assisted recall on tested = 0.25
```

未测 truth：

```text
formQuickIndex
formSetSafeWanWebMan
fromWizardHandle
```

这不是 strict benchmark：

- 使用了 runtime-assisted NVRAM shim 和 NVRAM 数据，且依赖显式 asset roots；
- 没有通过当前 `new_firmware_pipeline` 的完整 discovery/repair 自动流程；
- 没有负例 truth，precision 仍为 null；
- 动态 run 的 `run_conditions` 还缺
  `inputs.hints_used/profile_assisted/runtime_profiles_used/support_profile_used/
  init_runtime_probe_enabled` 和 `runtime.qemu_versions`，不会与其它结果误判为
  `same_verified`。

25% 的 runtime-assisted recall 表明 AC15 的静态/动态覆盖仍有很大缺口；
它不代表“没有漏洞”，也不能把未验证的 29 条链当安全。

## 证据与清理

- 32 个 reports/dynamic.json 的完整压缩包保存在本地证据目录；
- VM 的 rootfs、reports、accepted adapter、临时 result/log、qemu/cfmd/httpd
  进程和 mount 均已清理；端口 80 无残留 listener；
- 本轮没有改产品代码；
- 全量测试仍为 `Ran 862 tests / OK (skipped=8)`；VM 定向 174/OK；
- 6 case 本轮未重跑；Round 12 实测仍为 **21/22**。

## 仍未完成

- Round 19 已通过完整 local pipeline 自动产生 runtime-assisted AC15 accepted；
  但 local dynamic 循环缺 per-report 服务重启，需要修复后重跑；
- strict profile-less 新固件只读验收；
- 目标固件 tier B / 真实内核设备层；
- negative truth 与 precision；
- 提高 AC15 低 recall（32 tested 中仅 8 个找到）。

## 证据

- `docs/evidence/2026-12-30-ac15-runtime-assisted-dynamic/ac15-runtime-assisted-dynamic-summary.json`
- `docs/evidence/2026-12-30-ac15-runtime-assisted-dynamic/ac15-runtime-assisted-dynamic-result.json`
- `docs/evidence/2026-12-30-ac15-runtime-assisted-dynamic/ac15-runtime-assisted-dynamic-receipts.json`
- `docs/evidence/2026-12-30-ac15-runtime-assisted-dynamic/truth-comparison.json`
- `docs/evidence/2026-12-30-ac15-runtime-assisted-dynamic/ac15-runtime-dynamic.log`
- `docs/evidence/2026-12-30-ac15-runtime-assisted-dynamic/ac15-runtime-assisted-dynamic-reports.tar.gz`
  （本地完整 reports 归档；`.gitignore` 的 `*.tar.gz` 规则会忽略它）
- `docs/evidence/2026-12-30-ac15-runtime-assisted-dynamic/ac15_runtime_dynamic_test.py`
