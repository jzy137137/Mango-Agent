# Linksys MBE7000 / MX6200 1.0.14：C 静态扫描、Lua/JNAP 候选与 JNAP 动态验证

日期：2026-12-31
目标：
- **Linksys MBE7000**，firmware **1.0.14.216607**，ARM32 little-endian，rootfs 139MB
- **Linksys MX6200**，firmware **1.0.14.216738**，ARM32 little-endian，rootfs 127MB

证据目录：[docs/evidence/2026-12-31-linksys-mbe7000-mx6200-static](evidence/2026-12-31-linksys-mbe7000-mx6200-static)

## 0. 结论摘要

1. **两个目标已完成 fresh multi-scanner 与 C 源-汇候选 Study**：
   - MBE7000：`jnap` 2 个 candidate，`lighttpd` 2 个 candidate；均无 keep、无 queue。
   - MX6200：`jnap` 2 个 candidate，`lighttpd` 2 个 candidate；均无 keep、无 queue。
2. **主要风险不在 native C 源-汇候选，而在 Lua/JNAP**：
   - 两个固件各扫描 185 个 Lua 文件，均得到 **22 条候选**（16 high / 6 review）；
   - 包含公开 **CVE-2026-155219** 对应的 `setup.stopBlinkingNodeLed`（`setup.lua`，`delayTimer` → `os.execute`）；
   - 两个固件的 `libjnap_setup.so`、`setup.lua`、`JNAP/modules/setup_server.lua` 和 `libhdk.so` 字节级相同，延续 sibling 对比结论。
3. **JNAP 动态验证（runtime-assisted）已完成选定 action 的实测**：
   - 两个目标均使用**原版 `usr/sbin/jnap`** 搭建 chroot + `qemu-arm-static` 最小运行时；
   - `CheckAdminPassword3(admin)` → `OK`，`isPasswordValid=true`；
   - `nodes/setup/StopBlinkingNodeLed` 的合法整数 `delayTimer`（0、1）→ `OK`；
   - 字符串 `"0"` 与命令注入 payload → **`_ErrorInvalidInput`**（`Invalid string member value for element "delayTimer"`），没有进入 Lua `os.execute`；
   - 未认证请求 → `_ErrorUnauthorized`；所有注入 marker 文件均不存在；
   - 因此 **CVE-2026-155219 的公开字符串命令注入 PoC 在本轮 MBE7000/MX6200 1.0.14 上未复现**，HDK schema 强制 `delayTimer` 为整数。该结果不计为 dynamic RCE positive。
   - 额外非破坏性探测：`BTSelfDisconnect`、`ClientDeauth` 正常输入可用，字符串/注入输入被 schema 拒绝；`UploadSysinfoData`、`StartWiredBlinkingNode` 注入也被拒绝；无 marker。
   - **22 条 Lua 候选均完成 action 映射与 disposition**：10 条 schema 拒绝、3 条 shellEscape 安全、1 条 sysinfo 白名单、2 条 master-mode 阻断、1 条 CVE schema 阻断、5 条破坏性动作未运行；没有新增命令注入确认（见 4.5 节）。
4. **CVE 对照**：
   - NVD：`CVE-2026-155219` 影响 Linksys LN1400、MBE7000、MX6200 **1.0.14**，函数 `stopBlinkingNodeLed`，参数 `delayTimer`，导致 OS command injection；
   - 该 Lua 候选在 MBE7000/MX6200 的静态扫描中存在，但动态上被 schema 限制，未复现为 RCE；
   - NVD 还列出 MX6200 旧固件 1.0.8 的 `CVE-2024-40750`（安装阶段 Wi-Fi 密码明文），与本轮 1.0.14 测试无直接关系。
5. **工具修复**：将 `lua_script_scan` 作为可选 `lua` 类接入 `mango.tools.multi_scanner`，并增加单元测试；合并调用示例：
   ```text
   python -m mango.tools.multi_scanner --config ... --binary ... \
       --rootfs ... --classes sink,auth,credentials,lua
   ```
   此前只有 C 三类扫描，JNAP/Lua 候选需要单独跑 Lua scanner。

## 1. 静态扫描结果

| 目标 | 二进制 | source-sink candidates | auth-logic | credentials | Study 结果 |
|---|---|---:|---:|---:|---|
| MBE7000 | `usr/sbin/jnap` | 2 | 0 / 213 scanned / 118 decompiled / 95 errors | 94 | 2 unresolved，0 chains，0 keep/queue |
| MBE7000 | `usr/sbin/lighttpd` | 2 | 0 / 781 / 566 / 215 errors | 94 | `proc_open` demoted (`taint-not-in-format`)；`open_logfile_or_pipe` unresolved |
| MX6200 | `usr/sbin/jnap` | 2 | 0 / 211 / 117 / 94 errors | 94 | 2 unresolved，0 chains，0 keep/queue |
| MX6200 | `usr/sbin/lighttpd` | 2 | 0 / 781 / 566 / 215 errors | 94 | `proc_open` demoted；`open_logfile_or_pipe` unresolved |

候选详情：
- MBE7000 `jnap`：`sub_11B3C`（`0x11b3c`，引用 `strcpy`/`strcat`/`system`），`sub_12C40`（`0x12c40`，引用 `execv`）→ 2 unresolved，0 chains。
- MBE7000 `lighttpd`：`proc_open`（`0x24748`，`execl`）、`open_logfile_or_pipe`（`0x27040`，`execl`）→ 前者 demoted，后者 unresolved。
- MX6200 `jnap`：`sub_11A90`（`0x11a90`，`strcpy`/`strcat`/`system`）、`sub_12B94`（`0x12b94`，`execv`）→ unresolved。
- MX6200 `lighttpd`：与 MBE7000 同址同函数（`proc_open`/`open_logfile_or_pipe`）→ demoted/unresolved。

结论：
- C 源-汇管线在这两个目标上没有产生 keep 或 dynamic queue；`proc_open` 的 `execl` 来自 lighttpd 配置/日志文件行为，被 `taint-not-in-format` 降级。
- `jnap` 的 2 个 candidate 没有提取到 source→sink 链（0 chains）；本轮进一步核查完整伪代码后确认它们不是 JNAP action handler：`sub_11B3C`/`sub_11A90` 是 `void __noreturn` CGI 主入口（加载模块并调用 `HDK_SRV_HandleRequestEx3`），`sub_12C40`/`sub_12B94` 是管理员认证/固定 `/usr/bin/cryptpw` 辅助例程；没有 HTTP 请求 source 直接进入其 `system`/`strcpy`/`execv`。详见 [jnap-c-static-zero-chain-analysis.md](evidence/2026-12-31-linksys-mbe7000-mx6200-static/jnap-c-static-zero-chain-analysis.md)。工具后续应在候选阶段做 handler 角色标注/降级，而不是把这些主入口当作漏洞。

## 2. Lua/JNAP 扫描

`multi_scanner --classes lua` 与单独的 `lua_script_scan` 结果一致：

| 目标 | Lua files seen | candidates | high | review |
|---|---:|---:|---:|---:|
| MBE7000 | 185 | 22 | 16 | 6 |
| MX6200 | 185 | 22 | 16 | 6 |

高置信候选（节选）：
- `usr/local/lib/lua/5.1/setup.lua` `_M.stopBlinkingNodeLed`（`delayTimer` → `os.execute`）— **CVE-2026-155219**
- `device.lua` `_M.reboot`（`deviceUUID` → `os.execute`）
- `diagnostics.lua` `_M.requestSysinfoData2`（`sections`/`uploadWhenFinished` → `io.popen`）
- `nodes_diagnostics.lua` `uploadSysinfoData` / `getBackhaulDeviceInfo` / `refreshSlaveBackhaulData`
- `platform.lua` `restoreFactoryDefaults`
- `bluetooth.lua` `btSelfDisconnect`（`duration`）

与 LN1400 的对照（历史证据与本轮结果）：
- 三个固件的 `libjnap_setup.so` SHA-256 相同：`87551c...`；
- 本轮 MBE7000/MX6200 的 `setup.lua` SHA-256 均为 `6afb5797...`，`setup_server.lua` 均为 `eab05246...`；
- LN1400 动态测试中，`delayTimer` 字符串/字符串 payload 被 HDK schema 拒绝，仅整数可通过；
- **本轮在 MBE7000/MX6200 上用原版 `jnap` 直接复验了相同结论**（见第 4 节），不再只是 sibling 推断；
- 这并不证明其他 Lua 候选不存在，但说明**不能仅凭 Lua source→sink 静态命中就宣称 RCE**。

## 3. CVE 对照

NVD keyword 查询：
- `Linksys MBE7000`：1 条，`CVE-2026-155219`
- `Linksys MX6200`：2 条，`CVE-2026-155219`、`CVE-2024-40750`
- `Linksys LN1400`：1 条，`CVE-2026-155219`

`CVE-2026-155219` 描述要点：
- 产品：Linksys LN1400 / MBE7000 / MX6200 1.0.14
- 函数：`stopBlinkingNodeLed`（`setup.lua`）
- 参数：`delayTimer`
- 影响：OS command injection → `os.execute`

本轮动态结论：
- 静态 Lua 扫描在两个目标均命中；
- 两个目标动态上均只接受整数 `delayTimer`，字符串/命令注入被 `_ErrorInvalidInput` 拦截；
- **未复现公开 PoC，不计入 positive**。HDK schema 在进入 Lua 前完成类型校验，是当前 1.0.14 固件上的实际缓解点；但这不否定其他调用路径或其他固件版本的风险。

`CVE-2024-40750`：
- 影响 MX6200 1.0.8 安装阶段 Wi-Fi 密码明文传输；与 1.0.14 动态测试无直接关系。

## 4. JNAP 动态验证（runtime-assisted）

### 4.1 运行时与认证

这是 chroot + `qemu-arm-static` 的最小运行时，不是完整固件启动：

- 使用原版 `usr/sbin/jnap`、`libhdk.so`、`libjnap_*.so` 和 JNAP Lua 模块；
- 人工构造 `/tmp/syscfg.db`、启动 `syseventd`，用最小 lighttpd 配置把 `/JNAP/` 的 CGI 指向 `/usr/sbin/jnap`；
- 使用固件默认管理员 `admin:admin`；`CheckAdminPassword3` 验证通过；
- 未完整启动无线/蓝牙/WAN/backhaul/云服务；`GetDeviceInfo` 的硬件字段为空，但 action registry 可用。

目标二进制与共享文件：
- MBE7000 `usr/sbin/jnap` SHA-256：`bd5ad83e093004df24ba84e07dc799aea44a75796a73a985f9e915e5bbed862f`
- MX6200 `usr/sbin/jnap` SHA-256：`5bc910d7050ae84c2badbd7acb297601a7c193d0e1564283f1d1818b3b5eddba`
- 两个目标 `libjnap_setup.so` SHA-256：`87551c3527fbec9aec351e9331891fbff587134190205ad8798229baf79050bc`
- 两个目标 `lib/libhdk.so` MD5：`7f8da4ae122726786fa9465b494ddd3c`

MX6200 认证 bootstrap 注意点：
- 原版 MX6200 `jnap` 在 admin action 上会读取 `admin_auth_failed_limit` 与事件 `jnap_auth_failed_attempts`；最小运行时两者未初始化时被 `atoi` 为 0，触发 `0 <= 0` 的认证失败预检查，返回 `_ErrorUnauthorized`；
- 显式设置 `syscfg admin_auth_failed_limit=5` 与 `sysevent set jnap_auth_failed_attempts 0` 后，MX6200 原版 `jnap` 的认证恢复正常；
- MBE7000 的较新 `jnap` 不做该比较，因此无需额外 seed；
- 这是最小运行时初始化差异，不是固件漏洞。完整启动步骤见 [JNAP runtime notes](evidence/2026-12-31-linksys-mbe7000-mx6200-static/jnap-runtime-notes.md)。

### 4.2 CVE-2026-155219 相关 action 结果

统一请求头：`X-JNAP-ACTION: http://linksys.com/jnap/<action>`，`X-JNAP-Authorization: Basic base64("admin:admin")`（同时带 `Authorization`）。

| 用例 | MBE7000 | MX6200 |
|---|---|---|
| `core/CheckAdminPassword3`，密码 `admin` | `OK`，`isPasswordValid=true` | `OK`，`isPasswordValid=true` |
| `nodes/setup/StopBlinkingNodeLed`，`{"delayTimer":0}` | `OK` | `OK` |
| 同上，`{"delayTimer":1}` | `OK` | `OK` |
| 同上，`{"delayTimer":"0"}` | `_ErrorInvalidInput`（Invalid string member value） | 同左 |
| 同上，`{"delayTimer":"0; touch /tmp/..._pwn;"}` | `_ErrorInvalidInput` | 同左 |
| 同上，`{"delayTimer":";id>/tmp/..._led_pwn;#"}` | `_ErrorInvalidInput` | 同左 |
| 同上，未认证 `{"delayTimer":0}` | `_ErrorUnauthorized` | `_ErrorUnauthorized` |
| `nodes/setup/StartBlinkingNodeLed`，带 `delayTimer` | `_ErrorInvalidInput`（unexpected member） | 同左 |
| 注入 marker 文件 | 均不存在 | 均不存在 |

结论：
- 合法整数路径可以到达 `stopBlinkingNodeLed` 并执行正常命令；
- 任何字符串/注入 `delayTimer` 在 HDK 反序列化阶段即被拒绝，Lua 的 `tostring(input.delayTimer)` 与 `os.execute` 未收到攻击者字符串；
- 因此 CVE-2026-155219 的公开字符串 PoC 未复现，未计入 dynamic positive。

### 4.3 额外安全候选探测

在两个目标上以相同请求做了非破坏性探测：

| action / 字段 | 正常输入 | 注入输入 |
|---|---|---|
| `nodes/bluetooth/BTSelfDisconnect` / `duration` | 整数 1 → `OK` | 字符串 → `_ErrorInvalidInput`（Invalid string member value） |
| `wirelessap/ClientDeauth` / `macAddress` | `AA:BB:CC:DD:EE:FF` → `OK` | 带 `; touch ...` → `_ErrorInvalidInput`（deserialize macAddress 失败） |
| `nodes/diagnostics/UploadSysinfoData` / `uploadRequestUUID` | `ErrorNoWANConnection` | 带 `; touch ...` → `_ErrorInvalidInput` |
| `nodes/setup/StartWiredBlinkingNode` / `deviceID` | `ErrorDeviceNotInMasterMode` | 带 `; touch ...` → `_ErrorInvalidInput` |
| `nodes/diagnostics/RefreshSlaveBackhaulData` / `deviceUUID` | `ErrorDeviceNotInMasterMode` | `_ErrorInvalidInput` |
| `nodes/diagnostics/GetBackhaulInfo` / `GetBackhaulInfo2` | `ErrorDeviceNotInMasterMode` | —（无输入） |
| `diagnostics/RequestSysinfoData2` / `sections` | 最小运行时 `supportedSysinfoSections=[]` → `ErrorInvalidSection` | 注入元素 → `ErrorInvalidSection`；字符串 `sections` → `_ErrorInvalidInput` |
| `nodes/smartconnect/GetOnboardingStatus` / `deviceID` | 缺字段 → `_ErrorInvalidInput` | `_ErrorInvalidInput` |
| `nodes/smartconnect/SmartConnectConfigure` | 正常请求未做完整模式测试 | `configApSsid`/`srpLogin`/`srpPassword` 注入后返回 `OK`（WANInterruption），无 marker；源码使用 `util.shellEscape` |

两个目标均未产生 marker 文件；字符串输入同样在 schema 层被拦截。`BTSelfDisconnect`、`ClientDeauth`、`StartBlinkingNodeLed`（空 body）等正常路径可执行，并未出现新的命令注入确认。

额外带 WAN 校验的 `UploadSysinfoData` 在最小运行时通常先返回 `ErrorNoWANConnection`，因此即使 schema 通过也不能据此确认 sink 可达；本轮未伪造 WAN 状态。
补充 action 原始输出：[jnap-extra-actions.json](evidence/2026-12-31-linksys-mbe7000-mx6200-static/jnap-extra-actions.json)、[jnap-smartconnect-probe.json](evidence/2026-12-31-linksys-mbe7000-mx6200-static/jnap-smartconnect-probe.json)。

### 4.4 边界

- 22 条 Lua 候选均已完成 action 映射和 disposition（4.5 节）；`restoreFactoryDefaults`、`restorePreviousFirmware`、`reboot` 等 5 个破坏性动作未运行；
- 没有真实无线/蓝牙、WAN、backhaul 或云服务，未完整执行启动脚本；
- `GetDeviceInfo` 等输出为空字段，最小 syscfg/utstate 与真实设备启动后的状态不同；
- 因此 Linksys 两个目标在本轮**没有动态 RCE positive**；它们是“静态候选 → 动态 schema/认证/白名单验证”的结果，不包含破坏性动作或真实 master/WAN 状态下的验证。

### 4.5 22 条 Lua 候选 disposition

完整逐条映射见 [lua-candidate-disposition.json](evidence/2026-12-31-linksys-mbe7000-mx6200-static/lua-candidate-disposition.json)：

| disposition | 数量 | 说明 |
|---|---:|---|
| `dynamic_schema_reject` | 10 | 字符串/UUID 注入被 HDK schema 拒绝，无 marker |
| `dynamic_shell_escape_safe` | 3 | `SmartConnectConfigure` 四字段注入返回 `OK`，无 marker；源码对四字段使用 `util.shellEscape` |
| `dynamic_schema_whitelist` | 1 | `RequestSysinfoData2`；sections 需在白名单，最小运行时白名单为空，注入无效 |
| `dynamic_mode_blocked` | 2 | backhaul/discover 路径在最小运行时返回 `ErrorDeviceNotInMasterMode` |
| `cve_schema_blocked` | 1 | `StopBlinkingNodeLed`；整数 `delayTimer` 可用，字符串注入被 schema 拒绝（CVE-2026-155219 未复现） |
| `not_run_destructive` | 5 | `core/Reboot2`、`core/FactoryReset/FactoryReset2`、`diagnostics/RestorePreviousFirmware` 等，主动跳过 |

合计 22/22 条候选已有 action 映射；没有新增已确认的命令注入/RCE。

## 5. 剩余缺口与后续

1. **破坏性/状态依赖路径**：`core/Reboot2`、`core/FactoryReset/FactoryReset2`、`diagnostics/RestorePreviousFirmware` 未运行；`UploadSysinfoData`、backhaul、discover 等依赖 WAN/master 状态，需受控状态或真实设备重测。
2. **C 静态缺口**：已核查 `jnap` 的 0-chain 候选：主入口与认证辅助例程均非 HTTP handler，无可路由请求 source；未发现直接 C 漏洞。后续工具应在候选生成阶段标注/降级 `__noreturn` main、认证 helper 和固定路径 `execv` 模式。
3. **工具增强**：把 22 条候选的 action 映射/disposition 接入统一报告；保留 schema 拒绝、白名单、模式阻断和破坏性未测的区别。

## 6. 证据文件

- 静态摘要：[linksys-static-summary.json](evidence/2026-12-31-linksys-mbe7000-mx6200-static/linksys-static-summary.json)
- CVE 对照：[linksys-cve-crosscheck.json](evidence/2026-12-31-linksys-mbe7000-mx6200-static/linksys-cve-crosscheck.json)
- JNAP 动态证据：
  - [MBE7000 JNAP 完整证据](evidence/2026-12-31-linksys-mbe7000-mx6200-static/mbe7000-jnap-full-evidence.json)
  - [MX6200 JNAP CVE 证据](evidence/2026-12-31-linksys-mbe7000-mx6200-static/mx6200-jnap-cve-dynamic-evidence.json)
  - [MX6200 JNAP 额外候选](evidence/2026-12-31-linksys-mbe7000-mx6200-static/mx6200-jnap-extra-candidates.json)
  - [MBE7000 剩余 action 探测](evidence/2026-12-31-linksys-mbe7000-mx6200-static/jnap-extra-actions.json)
  - [SmartConnectConfigure 注入探测](evidence/2026-12-31-linksys-mbe7000-mx6200-static/jnap-smartconnect-probe.json)
  - [22 条 Lua 候选 disposition](evidence/2026-12-31-linksys-mbe7000-mx6200-static/lua-candidate-disposition.json)
  - [JNAP 运行时与复现说明](evidence/2026-12-31-linksys-mbe7000-mx6200-static/jnap-runtime-notes.md)
- MBE7000 multi-scan：
  - [jnap](evidence/2026-12-31-linksys-mbe7000-mx6200-static/mbe7000-multi-scan-jnap.json)
  - [lighttpd](evidence/2026-12-31-linksys-mbe7000-mx6200-static/mbe7000-multi-scan-lighttpd.json)
  - [lua](evidence/2026-12-31-linksys-mbe7000-mx6200-static/mbe7000-multi-scan-lua.json)
- MX6200 multi-scan：
  - [jnap](evidence/2026-12-31-linksys-mbe7000-mx6200-static/mx6200-multi-scan-jnap.json)
  - [lighttpd](evidence/2026-12-31-linksys-mbe7000-mx6200-static/mx6200-multi-scan-lighttpd.json)
  - [lua](evidence/2026-12-31-linksys-mbe7000-mx6200-static/mx6200-multi-scan-lua.json)
- Lua 候选归一化：
  - [MBE7000](evidence/2026-12-31-linksys-mbe7000-mx6200-static/mbe7000-lua-scan-normalized.json)
  - [MX6200](evidence/2026-12-31-linksys-mbe7000-mx6200-static/mx6200-lua-scan-normalized.json)
- 静态 Study report 副本：[reports/](evidence/2026-12-31-linksys-mbe7000-mx6200-static/reports)
- `jnap` C 0-chain 候选分析：[jnap-c-static-zero-chain-analysis.md](evidence/2026-12-31-linksys-mbe7000-mx6200-static/jnap-c-static-zero-chain-analysis.md)
