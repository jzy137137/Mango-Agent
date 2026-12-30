# local pipeline：动态阶段 crash 后逐 report 重启 accepted service（Round 20）

日期：2026-12-30。Round 19 的完整 AC15 pipeline 在 dynamic 阶段只得到
1 positive，后来定位为 local `run_new_firmware_with_repair` 的动态循环没有在
某个 report 崩溃后、下一个 report 前重启 accepted service；服务死亡后剩余
report 全部 `no-listener`。

> 后续更新（Round 21）：已用修复后的代码从 discovery 完整重跑 AC15 local
> pipeline，得到 32 records / 12 positive、12 次重启均 executed；同时记录
> runtime assistance 产品审计字段。该完整运行也暴露同一 report 内后续
> chain 的 no-listener（5 条 identity false 行），见
> `docs/2026-12-30-AC15-Full-Pipeline-Restart-Verified.md`。

## 修复

在 `new_firmware_runner.run_new_firmware_with_repair` 中复用
`run_new_firmware_live` 的服务生命周期逻辑：

- 每轮循环维护 `previous_crash`；
- 从第二个 report 开始，如果上一个 record 的 `dynamic_verdicts` 含
  `dynamic_crash`，或 `_service_reachable()` 返回不可达：
  - 调用 `_restart_accepted_service(accepted_adapter, rootfs, host, port, ...)`；
  - 在重启记录中写入 `before_folder`；
  - 重新调用 `_service_identity_for()` 并写入 `service_identity`；
- 每个 record 后更新 `previous_crash`；
- 结果新增 `service_restarts` 列表；
- 其它行为不变：支持 support profile 禁用、service identity gate/record、
  coverage feedback 和既有清理逻辑。

## 自动化测试

- 新增 `TestRepairRunnerDynamicLifecycle`：
  - 两个 report：第一个返回 `dynamic_crash`；
  - `_service_reachable` 即使在端口仍可达时，第二个 report 前也必须重启；
  - 断言 `_restart_accepted_service` 调用 1 次、`before_folder == "b"`、
    重启记录带 service identity；
  - 断言最终 `record_count=2`、`positive_count=1`、`service_restarts` 长度 1。
- Windows 全量：`Ran 863 tests / OK (skipped=8)`。
- VM POSIX 定向（init/runtime/repair/runtime-probe/pipeline/runner/
  blockers/fuzzer/PoC/taint/conditions/reference-board）：
  `Ran 175 tests / OK`。

## 真实 AC15 生命周期验证

使用 Round 19 完整 pipeline 得到的 accepted adapter、同一批 32 个 AC15
reports 和干净 rootfs 副本，直接调用
`run_new_firmware_with_repair(..., max_rounds=1)`，不调用 LLM；验证修复后的
local dynamic 循环。

结果：

```text
stage = dynamic_done
records = 32
positive_count = 8
service_restart_count = 8
elapsed_s = 830.3
```

8 个重启全部：

```text
status = executed
ok = true
service_identity.verified = true
```

8 个 positive：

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

链级 verdict：

```text
dynamic_confirmed = 0
dynamic_crash = 8
dynamic_unverified = 29
dynamic_no_crash = 17
```

请求行状态：

```text
rows = 140
crash = 8
no-crash = 103
auth-required = 28
env-broken = 1
```

请求级身份收据：

```text
with_identity = 140
verified_true = 140
verified_false = 0
verified_unknown = 0
```

`dynamic_support_profile_enabled=false`、`dynamic_profiles_used=[]`。
这与 Round 18 live 路径的 8 positive 结果一致，说明修复恢复了 local
pipeline 动态循环的正确服务生命周期。

## 口径

这是 **runtime-assisted**：使用 Tenda NVRAM shim/NVRAM 数据，依赖显式
`MANGO_PROBE_ASSET_ROOTS`，不是 strict profile-less。本轮直接复用已 accepted
adapter，没有重新跑 discovery/LLM 修复；完整 `new_firmware_pipeline` 用修复后
代码从 discovery 重新跑的最终确认仍需下一轮完成。

Truth 对照仅作上下文：

```text
truth tested = 32
found = 8
missed = 24
untested = 3
runtime-assisted recall on tested = 25%
```

precision 仍为 null（无负例 truth）。

## 测试与清理

- 本轮修改了 `new_firmware_runner.py` 和 `tests/test_new_firmware_runner.py`；
- VM 的 rootfs、reports、临时 result/log、qemu/cfmd/httpd 进程和 mount 已
  清理，端口 80 无残留 listener；
- 完整 reports 归档保留在本地证据目录，因 `.gitignore` 的 `*.tar.gz` 规则
  不提交到仓库。

## 下一步

用修复后的代码重新运行完整 `run_local_pipeline`（第 19 轮相同输入），确认
discovery → real-LLM repair → runtime-assisted accepted → 32 reports /
8 positive 的最终组合；之后仍需继续 strict profile-less 新固件验收。

## 证据

- `docs/evidence/2026-12-30-local-pipeline-restart-fix/summary.json`
- `docs/evidence/2026-12-30-local-pipeline-restart-fix/result.json`
- `docs/evidence/2026-12-30-local-pipeline-restart-fix/run.log`
- `docs/evidence/2026-12-30-local-pipeline-restart-fix/receipts.json`
- `docs/evidence/2026-12-30-local-pipeline-restart-fix/truth-comparison.json`
- `docs/evidence/2026-12-30-local-pipeline-restart-fix/ac15_restart_fix_test.py`
- `docs/evidence/2026-12-30-local-pipeline-restart-fix/windows-full-test.log`
- `docs/evidence/2026-12-30-local-pipeline-restart-fix/vm-targeted-tests.log`
- `docs/evidence/2026-12-30-local-pipeline-restart-fix/reports.tar.gz`（本地归档）
