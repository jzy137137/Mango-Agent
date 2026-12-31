# Linksys MBE7000 / MX6200 1.0.14：C 静态扫描、Lua/JNAP 候选与 CVE 对照

日期：2026-12-31
目标：
- **Linksys MBE7000**，firmware **1.0.14.216607**，ARM32 little-endian，rootfs 139MB
- **Linksys MX6200**，firmware **1.0.14.216738**，ARM32 little-endian，rootfs 127MB

证据目录：[docs/evidence/2026-12-31-linksys-mbe7000-mx6200-static](evidence/2026-12-31-linksys-mbe7000-mx6200-static)

## 0. 结论摘要

1. **两个新目标已完成 fresh multi-scanner 与 C 源-汇候选 Study**：
   - MBE7000：`jnap` 2 个 candidate，`lighttpd` 2 个 candidate；均无 keep、无 queue。
   - MX6200：`jnap` 2 个 candidate，`lighttpd` 2 个 candidate；均无 keep、无 queue。
2. **主要风险不在 native C 源-汇候选，而在 Lua/JNAP**：
   - 两个固件各扫描 185 个 Lua 文件，均得到 **22 条候选**（16 high / 6 review）；
   - 包含公开 **CVE-2026-155219** 对应的 `setup.stopBlinkingNodeLed`（`setup.lua`，`delayTimer` → `os.execute`）；
   - 两个固件的 `libjnap_setup.so` 与 `JNAP/modules/setup_server.lua` 与 LN1400 字节级相同，延续 sibling 对比结论。
3. **CVE 对照**：
   - NVD：`CVE-2026-155219` 影响 Linksys LN1400、MBE7000、MX6200 **1.0.14**，函数 `stopBlinkingNodeLed`，参数 `delayTimer`，导致 OS command injection；
   - 该 Lua 候选在 MBE7000/MX6200 的静态扫描中存在；
   - 但之前 LN1400 动态证据表明 HDK schema 强制 `delayTimer` 为整数，公开字符串 PoC 被 `_ErrorInvalidInput` 拦截；MBE7000/MX6200 schema 共享，因此本次**未宣称动态复现** CVE-2026-155219。
   - NVD 还列出 MX6200 旧固件 1.0.8 的 `CVE-2024-40750`（安装阶段 Wi-Fi 密码明文），与本轮 1.0.14 测试无直接关系。
4. **工具修复**：将 `lua_script_scan` 作为可选 `lua` 类接入 `mango.tools.multi_scanner`，并增加单元测试；合并调用示例：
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
- `jnap` 的 2 个 candidate 没有提取到 source→sink 链（0 chains），是值得进一步修的工具缺口：候选函数含 `system`/`strcpy`，但 Study 当前未能解析出参数流或控制流。后续应检查 `jnap` 的调用约定/间接调用/IDA 反编译失败，而不是直接把这些函数当作漏洞。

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

与 LN1400 的对照（历史证据）：
- 三个固件的 `libjnap_setup.so` SHA-256 相同：`87551c...`；
- 三个固件的 `setup.lua` / `setup_server.lua` 语义相同（仅注释/日期差异）；
- LN1400 动态测试中，`delayTimer` 字符串/字符串 payload 被 HDK schema 拒绝，仅整数可通过；因此公开 CVE-2026-155219 的字符串命令注入 PoC 在 LN1400 未复现，MBE7000/MX6200 共享相同 schema descriptor。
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
- 本轮静态 Lua 扫描在两个目标均命中；动态复现受 schema 限制（sibling 证据），未计入 positive。

`CVE-2024-40750`：
- 影响 MX6200 1.0.8 安装阶段 Wi-Fi 密码明文传输；与 1.0.14 动态测试无直接关系。

## 4. 下一步（Linksys 动态缺口）

1. **JNAP 运行时**：启动 lighttpd + jnap 需要 syscfg、syseventd、syslogd、`/tmp/var`、lighttpd 配置生成、可能还要 `/usr/sbin/tr069` 库路径；MBE7000/MX6200 的动态阶段本轮未完成。
2. **动态动作测试**：在 LDK/HDK schema 约束下测试 22 个 Lua 候选；不能绕过 schema 直接声称 RCE。
3. **C 静态缺口**：`jnap` 的 `sub_11B3C`/`sub_11A90` 等含危险 sink 但 0 chains，需要调查反编译参数/间接调用和函数边界，避免误以为“没有候选就没有漏洞”。
4. **工具增强**：把 Lua 候选映射到 JNAP action 路由，并将 Lua scanner 结果接入统一静态报告/动态 queue。

## 5. 证据文件

- 静态摘要：[linksys-static-summary.json](evidence/2026-12-31-linksys-mbe7000-mx6200-static/linksys-static-summary.json)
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
