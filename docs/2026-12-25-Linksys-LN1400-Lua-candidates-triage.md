# Linksys LN1400 1.0.14.216698 — Lua candidates triage progress (2026-12-25)

- Lua scanner: 22 candidate lines, **15 unique functions** (some lines are duplicate sinks in one function).
- Dynamic tested so far:
  - `setup.stopBlinkingNodeLed` (CVE-2026-155219): authenticated JNAP; `delayTimer` schema requires integer;
    public string payload -> `_ErrorInvalidInput`; **not reproduced HTTP**.
  - `device.reboot`: `core/Reboot2`; `deviceUUID` must be valid UUID; non-UUID injection -> `_ErrorInvalidInput`.
  - `bluetooth.btSelfDisconnect`: `BTSelfDisconnect`; `duration` string/string-number -> `_ErrorInvalidInput` (schema numeric).
- Remaining 12 unique functions are not yet dynamically tested; see
  `docs/evidence/2026-12-25-linksys-ln1400-jnap/lua-candidate-triage-progress.json` for the list.
- Note: 22 is line candidates, not 22 independent vulnerabilities.


## 更新：15 unique 候选 triage 完成分类

- **动态尝试、被 schema 拦截（4）**：stopBlinkingNodeLed、device.reboot、btSelfDisconnect、clientDeauth
- **静态假阳性/受结构化保护（8）**：requestSysinfoData2（sections 白名单）、smartConnectConfigure（util.shellEscape）、
  startWiredBlinkingNode（deviceID 需等于目录名）、startBlinkingNodeLed（等于 UUID）、getBackhaulDeviceInfo（无输入）、
  getOnboardingStatus（deviceID 只用于 syscfg 查询，命令用固定 path）、restorePreviousFirmware（无输入）、
  startDiscoverUnconfiguredWirelessNodes（无输入）
- **受运行态门控，尚未动态（3）**：uploadSysinfoData（WAN started 门控）、refreshSlaveBackhaulData（smartmode==2 门控）、
  restoreFactoryDefaults（破坏性，未打）
- 目前 **0 条动态确认**；CVE-2026-155219 的 HTTP 端被 numeric schema 挡，不是已复现。
- 详细状态：`docs/evidence/2026-12-25-linksys-ln1400-jnap/lua-candidate-triage-progress.json`


## 更新：3 个门控候选也已动态尝试，全部 schema-blocked

- `RefreshSlaveBackhaulData`: sysctx set smartmode=2 后 gate 通过；注入 deviceUUID → `_ErrorInvalidInput Failed to deserialize ... deviceUUID`，无 marker。
- `UploadSysinfoData`: uploadRequestUUID "x" → `_ErrorInvalidInput ... uploadRequestUUID`（UUID schema 先拦，未到 WAN gate）。
- `restoreFactoryDefaults` via `core/FactoryReset2`: 恶意 deviceUUID → 同样 `_ErrorInvalidInput ... deviceUUID`；未触发 reset，marker 无。
- 之前已建 rootfs 备份 `/home/vboxuser/ln1400-rootfs-before-factoryreset.tar.gz`（50MB）。
- **15/15 unique function triage 完成：0 动态 confirmed。**
