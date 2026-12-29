# service identity 请求级门槛（第十一轮）

日期：2026-12-29。第八轮把期望 listener 身份写进 session 级结果；这一轮把
同一检查推进到每次动态请求之前，并在身份不符/无法确认时阻断该请求。

## 之前缺什么

- `verify_listener_identity` 只能按一次 snapshot 检查 listener；
- new_firmware 结果中的 `service_identity` 是 session/restart 级收据；
- 请求之间如果 listener 发生变化，后续行仍可能沿用 session 级身份；
- `run_conditions` 没有记录 identity gate/record 开关。

## 这轮实现了什么

### 1. ServiceSession 请求级检查

`dynamic_runner.ServiceSession` 新增：

- `identity_verifier`：每次请求前调用的身份验证回调；
- `identity_gate`：严格模式；只有 `service_identity.verified == true` 才发送；
- `identity_check_result()`：返回 `(identity, blocked_result)`。

检查发生在发送 socket 之前。严格 gate 下：

- listener 身份匹配 → 正常请求，结果附带该次 `service_identity`；
- 身份不匹配 → 返回 `status: service-identity-failed`；
- 无法确认身份（例如 `/proc` 不可用、缺少期望 binary）→ 同样阻断。

控制请求、认证 pre-request、正常 Payload、crash 后 retry 和 DHMAPI 分支都走
这个 session 检查；Lua、UDP 和 one-shot 没有共享 listener 会话，严格模式下
不会被偷偷放行：

- `service_identity_gate` 与 `one_shot` 互斥；
- 严格模式下 Lua/UDP 直接得到 `service-identity-failed`；
- 没有 shared service session 时普通请求也不会绕过 gate。

### 2. run_queue 参数和收据

`dynamic_runner.run_queue` 新增：

- `service_identity_expected`：rootfs-absolute 的期望 binary 路径列表；
- `service_identity_record=True`：只记录，不阻断；
- `service_identity_gate=True`：严格阻断；
- `service_identity_verifier=...`：注入自定义验证器（测试/其他执行层）。

没有显式 expected 时，会尝试从 rootfs 与 binary 推导唯一路径；gate 开启但
无法得到 expected 且没有自定义 verifier 时，在真正执行前报
`ValueError`。`run_queue` 结果同时写：

- 每行 `result["service_identity"]`（紧凑 receipt）；
- 顶层 `service_identity_checks`（本轮所有检查记录，含 control/pre-request）；
- `measurements.service_identity_record/gate/expected`。

### 3. 新状态和新固件流水线

- `dynamic_rules` 新增 `service-identity-failed` 状态和标签；
- `chain_verdict` 不会把它降成 `dynamic_no_crash`；
- control 为该状态时也按 `dynamic_unverified` 处理；
- summary 单独计数并在 note 中提示。

`new_firmware_runner` 的 `run_new_firmware`、
`run_new_firmware_with_repair`、`run_new_firmware_live` 都新增
`service_identity_gate` / `service_identity_record`，并通过
`expected_service_binaries(rootfs, binary, adapter)` 传给 dynamic_kwargs。

CLI 新增：

```text
python -m mango.dynamic.new_firmware_runner ... --service-identity-record
python -m mango.dynamic.new_firmware_runner ... --service-identity-gate
python -m mango.dynamic.new_firmware_pipeline ... --service-identity-record
python -m mango.dynamic.new_firmware_pipeline ... --service-identity-gate
```

SSH pipeline 的远端命令也会转发这两个标志。

### 4. 条件等价性

`run_conditions.build_conditions` 和 `from_result` 增加：

- `dynamic.service_identity_gate`
- `dynamic.service_identity_record`

因此 gate/record 开关不同的两次运行不再被判为 `same_verified`。旧结果没有
这两个字段时保持 `unknown`，不会追认为相同。

## 验证

### 自动化

- Windows 全量（`MANGO_AC20_BINARY` 指向 AC20 httpd）：
  `Ran 853 tests / OK (skipped=6)`。
- VM POSIX 定向（init/runtime/repair/pipeline/fuzzer/PoC/taint/conditions）：
  `Ran 156 tests / OK`。
  - VM 仓库没有 `agent.py`，`tests.test_dynamic` 在 VM 无法导入；该模块已在
    Windows 全量中通过。
- 新增单测覆盖：
  - `ServiceSession` gate 阻断与通过收据；
  - 每次请求的 identity receipt；
  - gate/record 影响 conditions digest；
  - runner/pipeline 转发 flags；
  - `service-identity-failed` 不会变成 no-crash。

### 真实 `/proc` 对照（非固件）

在 VM 上启动 Python HTTP 服务，使用真实 `scan_process_tree("/")` 和
`verify_listener_identity`：

- listener 端口 `40417`，识别到 owner target `/usr/bin/python3`；
- 正确 expected：`verified=true`；
- 错误 expected `/bin/false`：`verified=false`；
- 严格 gate + 正确 expected：请求返回 `no-crash`、HTTP 200，并带真实
  `service_identity`；
- 严格 gate + 错误 expected：请求返回 `service-identity-failed`，未发送到
  服务端。

这是 host 进程控制组，证明请求级 gate 与真实 `/proc` 身份检查连通；
该 Python 对照不是固件 listener 正例；下面补充了真实 DIR-615 listener 对照。

### 真实固件 listener 对照：DIR-615

在 VM 上使用现有 DIR-615 accepted adapter（来自
`docs/evidence/2026-12-29-dir615-strictblind-v3/accepted-adapter.json`）在
rootfs 独立副本上启动服务。该 adapter/rootfs 来自此前 profile-assisted v3
fixture，已从 strict benchmark 撤回；本轮只用它启动真实目标服务，**不是新的
strict profile-less 或漏洞结果**。

- adapter preflight warnings 为空，acceptance 为 `accepted`；
- `scan_process_tree(rootfs)` 看到 1 个进程 / 2 个 listener，均为
  `qemu-mips-static /sbin/httpd`；
- listener owner `target_binary=/sbin/httpd`，SHA256
  `2bc18062ab4555d2523c66f32237eed302655a6ebb7273051bf992e3065ec519`；
- 正确 expected `/sbin/httpd`：`verified=true`，matched 2（IPv4/IPv6）；
- 错误 expected `/bin/false`：`verified=false`，matched 0；
- 严格 gate + 正确 expected：GET `/login.asp` 返回 `no-crash` / HTTP 200
  （resp_len 6301），该请求带真实 `service_identity.verified=true`；
- 严格 gate + 错误 expected：返回 `service-identity-failed`
  （`listener binary identity mismatch`）。

运行结束后 rootfs 副本已删除，未残留 qemu、mount 或端口 80 listener；`br0`
原本存在，adapter 记录 `created=false`，未删除。

## 仍然没有做到

1. 第 11 轮结束时没有真实固件的 listener 正例；第 12 轮 DIR-615 已取得
   listener 与 gate 正例，见上。M32 真实 init probe 仍无目标 listener。
2. gate 只按当前 `/proc/<pid>/root`、target binary/SHA 做身份匹配；nginx/
   FastCGI/proxy 等前端与后端不同身份仍未建模。
3. 请求级检查会增加 `/proc` 扫描成本；大 batch 可能需要缓存或差分优化。
4. family 专用协议（M60 DHMAPI 的内部登录）在进入 action 前检查一次，内部
   多步请求没有逐步重复检查。
5. 没有新的 strict profile-less 结果；6 case 回归已用当前代码重跑，仍为
   21/22（6 个 rc=0），见
   `docs/2026-12-29-Six-Case-Regression-Round12.md`。该 6 case 路径本身不是
   strict。
6. 第 11 轮结束时 tier B / reference board 仍未实现；第 13 轮已加入
   TinyEMU RV64 参考板 runner；最终新固件只读验收未做。

## 证据

- `docs/evidence/2026-12-29-service-identity-request-gate/windows-full-test.log`
- `docs/evidence/2026-12-29-service-identity-request-gate/vm-targeted-tests.log`
- `docs/evidence/2026-12-29-service-identity-request-gate/real-proc-gate-smoke.json`
- `docs/evidence/2026-12-29-service-identity-request-gate/identity_gate_smoke.py`
- `docs/evidence/2026-12-29-service-identity-request-gate/dir615-real-listener.json`
- `docs/evidence/2026-12-29-service-identity-request-gate/dir615_listener_smoke.py`
- `docs/evidence/2026-12-29-service-identity-request-gate/pipeline-help.txt`
- `docs/evidence/2026-12-29-service-identity-request-gate/runner-help.txt`
