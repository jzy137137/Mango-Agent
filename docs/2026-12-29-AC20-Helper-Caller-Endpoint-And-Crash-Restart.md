# AC20 helper caller-endpoint 传播与崩溃后重启（Round 28）

日期：2026-12-29。

## 结果

AC20 在严格盲测参数
`--no-support-profile --no-runtime-profiles --no-auto-hints` 下的完整
pipeline v31：

- accepted → `dynamic_done`
- **14 records / 12 positive**
- repair：2 rounds 后 accepted；1 次模型调用、9131 tokens、224.4s
- 12 次 report 间服务重启全部 `status=executed / ok=true`
- pipeline metadata：
  - `profile_assisted=false`
  - `support_profile_used=false`
  - `runtime_profiles_used=0`
  - `auto_hints_used=false`
  - `hints_count=0`
- `evidence_validator validate`：`ok=true / warnings=[] /
  blind_evidence=true`
- truth（`data/truth-ac20.json`）：
  `tested_truth=14 / tp=12 / fn=2 / recall=0.8571 / precision=null`
- 新增动态命中：**`save_virtualser_data`（C0016）**
- 新增动态测试但未证实：**`sub_48E628`（C0017）**

truth19 中当前已测试 14 个；未测试的 5 个是 `formSetRebootTimer`、
`fromAdvSetMacMtuWan`、`set_qosMib_list`、`sub_46A2AC`、`TendaTelnet`。
miss 的 2 个是 `fromSetWirelessRepeat`（C0004，Round 27 已纳入）与
`sub_48E628`（C0017，本轮新纳入）。

## 通用改动 1：firmware-wide endpoint 与 helper caller 传播

C0016/C0017 的 report 自身 `endpoints=[]`，且被 Study 以
`filtered/not-form/from-handler-and-no-endpoint` 过滤；但它们的 kept 链在
`source.location` 中记录了调用者 handler：

- C0016：`source.location.function = formSetVirtualSer`（`0x481b1c`）；
- C0017：`source.location.function = fromSetIpMacBind`（`0x48ea68`）。

其它 AC20 report 包含这些 handler 的 `websFormDefine` 注册证据：

- `SetVirtualServerCfg -> formSetVirtualSer`（`mapping_status=candidate`，
  `method=registration`）；
- `SetIpMacBind -> fromSetIpMacBind`（同上）。

新增通用逻辑：

1. `auto_batch.load_reports` / `firmware_endpoints`：读取整个 firmware 的
   report 集，合并去重全部 endpoint 映射，不再要求 helper 自己的 report
   带有 endpoint；
2. `poc_build.caller_endpoint_for`：用链的 `source.location.function` /
   `function_address` 匹配 endpoint；只接受
   - `mapping_status=found`，或
   - `mapping_status=candidate` + `method=registration` + handler 名称精确匹配；
   不接受 guessed/仅相似名称的候选，不按函数名或固件名硬编码；
3. `auto_batch.helper_candidate`：仅当
   - `keep.decision=filtered` 且 `filter_reason=not-form/from-handler-and-no-endpoint`；
   - 有 kept 链、链源可被请求控制；
   - 至少一条 kept 链能解析到 caller endpoint；
   - 函数自身没有直接 `found` endpoint；
   才把 helper 纳入动态队列；
4. `function_keep.dynamic_queue(..., include_filtered=True)` 生成 helper 队列；
   `auto_batch` 与 `new_firmware_runner` 传递 `caller_queue=True` 和
   `firmware_endpoints`；`dynamic_runner` 合并 endpoint、按需走
   `caller_endpoint_for`；
5. `poc_build.infer_source_param` / `function_request_fields` 在
   `source.arguments` 为空时回退到 `source.location.arguments`，因此 helper
   链能从调用者的 `websGetVar(wp, "list", ...)` 取得参数名 `list`。

本次动态请求形状（C0016 chain 1）：

```text
POST /goform/SetVirtualServerCfg
list=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA%2CB%2CC%2CD
status=crash, signal=SIGSEGV
```

C0016 chain 1（`sprintf`，`argument_index=2`）首个 64B 载荷即 SIGSEGV；
chain 2 的 5 个载荷均 `no-crash`。C0017 的两条链（`strcpy` / `sprintf`）
在 `/goform/SetIpMacBind` 下发送 10 个 `list` 载荷均 `no-crash`，没有
`auth-required`、`no-listener`。C0017 的 `dynamic_no_crash` 只表示当前
2 条链和载荷预算未证实，不是安全结论。

## 通用改动 2：崩溃后强制重启下一次服务

v29 中 C0010 崩溃后，C0011 的 `_service_reachable` 探针一度仍返回成功，
但随后动态验证得到 `control=no-listener`，导致 `formSetFirewallCfg` 被记为
`dynamic_unverified`；v28 同位置没有该现象。v30 又因动态阶段超时未完成
（远程进程在 C0004 的第二个链进行中被终止）。

Round 28 在 `run_new_firmware_live` 中记录上一条 record 是否含
`dynamic_crash`；若上一条崩溃，即使探针暂时成功，也在下一个 report 前强制
重启 accepted adapter。v31 的 12 次重启包含 C0011 之前的一次，C0011 恢复为
`positive`（`formSetFirewallCfg` chain 0 `dynamic_crash`）。重跑使用
`--dynamic-timeout 600`，避免远程阶段被 300s 默认超时截断。

v29 的中间结果（`14 records / 11 positive`，C0016 已命中、C0011
`dynamic_unverified`）保留在本地 `runs/new-firmware-pipeline-ac20-strictblind-clean-v29`；
最终证据以 v31 为准。

## 6 case 与全量测试

- Round 28 最终代码的 6 case 完整回归（Round 20）：**21/22**，6 个
  `case_runner` 全部 `rc=0`，见
  `docs/2026-12-29-Six-Case-Regression-Round20.md`；Round 19（Round 27
  代码）同样为 21/22。
- Round 28 的 helper 候选只在
  `filtered/not-form/from-handler-and-no-endpoint` 且 firmware-wide endpoint
  可解析时触发。扫描现有 6 case report 集：没有 `dynamic_queue` 为空但仍有
  kept 链的 report，因此 helper 候选为 0；`previous_crash` 重启改动仅在
  `new_firmware_runner`，case_runner 不使用它。
- Round 28 最终代码的全量测试：**759 passed / 4 skipped**。

## 限制

- C0017 仍未证实；truth19 还有 5 个函数未测试；
- `dynamic_no_crash` 不是安全；无负例 truth，precision 仍为 `null`；
- helper caller 传播依赖 source.location 明确记录调用者，且依赖 firmware
  内存在该调用者的注册 endpoint 证据；没有 endpoint 证据的 helper 不会被
  猜测执行；
- blind metadata 通过只说明未用 profile/hints，不等于外部独立复现。

## 证据

- `docs/evidence/2026-12-29-ac20-helper-caller-endpoint-v31/`
  - `result.json`、`accepted-adapter.json`、`validate.json`、`truth.json`
  - `pipeline.log`
  - `remote-dynamic/C0016/dynamic.json`、`dynamic.md`
  - `remote-dynamic/C0017/dynamic.json`、`dynamic.md`
  - `remote-dynamic/C0011/dynamic.json`、`dynamic.md`
  - `full-test.log`
