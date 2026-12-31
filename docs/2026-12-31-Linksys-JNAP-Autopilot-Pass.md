# Linksys MBE7000 JNAP/Lua autopilot 闭环报告

日期：2026-12-31  
目标：Linksys MBE7000 `1.0.14.216607`，`CVE-2026-155219`（JNAP `StopBlinkingNodeLed` / `setup.lua` / `delayTimer`）  
范围：**API 自动发现 adapter**，不传 `--adapter`，关闭旧 hints；使用新加的 Linksys/JNAP runtime profile。

## 1. 结论

- `agent.py autopilot` **端到端完成**：mapping → Lua Study → JNAP probe → API 自动发现 runtime adapter → 动态验证。
- 最终动态判定：**`dynamic_no_crash`**，依据：
  - control 请求返回 `{"result": "OK"}`；
  - 3/3 trigger 返回 `_ErrorInvalidInput`（`Invalid string member value for element "delayTimer"`）；
  - 所有 marker 均不存在，无崩溃日志。
- **没有确认 RCE**。HDK schema 在进入 Lua `os.execute` 之前把 `delayTimer` 强制为整数；公开的字符串注入 payload 在 HTTP 层被拒绝。
- API 自动发现：`bootstrap_lighttpd_jnap_auth`，**2 轮、53.7 秒、accepted**；`auto_hints_used=false`，`runtime_profiles_used=1`，`support_profile_used=false`。

## 2. 执行结果

### 2.1 阶段表

| 阶段 | 结果 | 关键证据 |
|---|---|---|
| static_scan | completed | C source-sink 去重 2；Lua sink 22 |
| cve_mapping | completed | `mode=jnap`；action `http://linksys.com/jnap/nodes/setup/StopBlinkingNodeLed`；绑定 1 个 Lua 候选 |
| study | completed | Lua Study：`_M.stopBlinkingNodeLed`，`setup.lua:535`，字段 `delayTimer`，`os.execute` |
| probe | completed | JNAP probe：`POST /JNAP/`，`X-JNAP-ACTION` 指向该 action，trigger body `{"delayTimer": "0; touch /tmp/..."}`，control body `{"delayTimer": 0}` |
| adapter | accepted | API 自动发现 + 修复 2 轮，53.7s；accepted adapter `bootstrap_lighttpd_jnap_auth` |
| dynamic | completed | `dynamic_no_crash`；control 正常；3/3 trigger 被 schema 拒绝；无 marker |
| overall | **dynamic_no_crash** | 不是 RCE positive，也不是动态未验证 |

### 2.2 动态响应

| 用例 | HTTP 状态 | 响应 | marker |
|---|---|---|---|
| control | 200 | `{"result": "OK"}` | — |
| trigger-1 | 200 | `_ErrorInvalidInput`，`Invalid string member value for element "delayTimer"` | 不存在 |
| trigger-2 | 200 | 同上 | 不存在 |
| trigger-3 | 200 | 同上 | 不存在 |

`classify_dynamic` 记录 `schema_rejected_cases=3`、`auth_rejected_cases=0`、`unknown_action_cases=0`、`trigger_markers=0`、`trigger_crashes=0`，因此判定为 `dynamic_no_crash`，原因中明确写入 schema rejection。

## 3. 本次补齐的能力

1. **JNAP action 映射**
   - `validate_cve_mapping` 接受受控的 `http(s)://{linksys|cisco}.com/jnap/...` action URL，并输出 `mode=jnap`、`endpoint_type=jnap_action`、`action`；
   - 其他任意 URL 仍被拒绝，避免 SSRF/任意远端地址；
   - 映射阶段不再要求 JNAP CVE 有 ELF 函数地址。
2. **Lua Study / 候选绑定**
   - 新增 `mango/analysis/lua_study.py`，把 Lua sink 候选与 mapping 的 function/action 绑定；
   - 输出文件、行号、函数、字段、sink、format、静态 chain 和限制说明；
   - 本次 22 个 Lua 候选中精确绑定 `setup.lua:535` 的 `stopBlinkingNodeLed`。
3. **JNAP probe 与 runner**
   - 支持 `POST /JNAP/`、JSON body、`X-JNAP-ACTION`、`X-JNAP-Authorization` 和 Basic auth；
   - trigger/control 都做严格 JSON 校验；支持 marker 与 crash 判定；
   - 新增 schema 拒绝、认证拒绝、未知 action 的显式字段，避免把 schema 拒绝误判为 RCE。
4. **Linksys/JNAP runtime profile**
   - 按 rootfs 的 `usr/sbin/jnap`、`lighttpd`、`setup.lua`、`libhdk.so` 识别；
   - 从 `etc/system_defaults` 识别 MBE7000（8085）或 MX6200（8086）；
   - 给出 qemu、`tr069` lib 链接、`syscfg`、admin auth、`syseventd`、最小 lighttpd、`CheckAdminPassword3` 验收等步骤；
   - API 自动发现实际使用了该 profile 并成功生成 adapter。
5. **runner 清理修复（本轮关键 bug）**
   - 修复了前一个用例的 chroot 进程（尤其是 `syseventd`）残留导致下一个用例 `Text file busy` 的问题；
   - 清理逻辑现在还移除 `tmp/syscfg.db`、`tmp/syscfg.shmid`，并回收本轮新建的 SysV shared memory；
   - 清理前 2 次运行时只有 1/3 trigger 成功，修复后 3/3 都正常完成。
6. **测试**
   - 新增 JNAP 映射/探测/分类、Lua Study、Linksys runtime profile 的单元测试；
   - 全量测试：**969 tests OK（skipped=10）**。

## 4. API 驱动证据

本次运行没有传 `--adapter`，`stage_adapter` 内部调用 discovery/composer/repair：

```powershell
$env:MANGO_VM_SUDO_PASSWORD = '<VM sudo password>'
python -X utf8 agent.py autopilot `
  --outdir runs\autopilot-linksys-jnap-api-v2 `
  --rootfs D:\chatgpt\cross-fw\linksys-mbe7000\rootfs `
  --binary D:\chatgpt\cross-fw\linksys-mbe7000\rootfs\usr\sbin\jnap `
  --ssh-target vboxuser@192.168.56.101 --ssh-key runs\pilot-vm\id_ed25519 `
  --remote-rootfs /home/vboxuser/mbe7000-api-run-rootfs `
  --remote-workdir /home/vboxuser/mango-autopilot/pilot-linksys-jnap-api-v2 `
  --cve CVE-2026-155219 --chain-engine auto
```

自动发现结果：

- adapter 名称：`bootstrap_lighttpd_jnap_auth`
- 修复轮次：2；耗时 53.7s；状态 accepted
- repair ledger：1 次修复调用，20,689 tokens
- `auto_hints_used=false`；`support_profile_used=false`；`runtime_profiles_used=1`
- adapter 实际启动 lighttpd、创建 `/usr/sbin/tr069`、初始化 syscfg/admin auth、发起 `CheckAdminPassword3` JNAP 请求；acceptance 为 `http_last_status=200`

**分工说明**：mapping、probe、adapter 的 actions 和 repair 均由 API 模型生成；工具只提供 JNAP/Lua/runtime 的通用执行与校验能力。Linksys runtime profile 是按固件家族特征匹配的通用提示，不包含“这个 CVE 的答案”。

## 5. 限制与边界

1. 本轮只对 **MBE7000 1.0.14.216607** 做了端到端动态验证；MX6200 的 8086 端口和额外认证 seed 只写入了 profile，未单独跑完动态。
2. IDA GUI + MCP 仍是静态阶段的运行前置，按当前约定不自动启动。
3. 动态结果是 runtime-assisted `chroot + qemu-arm` 最小运行时证据，不等同于物理真机全量复验。
4. 本次只验证了字符串 `delayTimer` payload 被 schema 拒绝；没有测试其他 Lua 候选或绕过路径，不能据此否定其他漏洞。
5. Windows 上解包的本地 rootfs 会丢失部分符号链接（例如 `sbin/syscfg_create`）；完整 chroot 运行使用 VM 上的完整 rootfs。

## 6. 证据索引

- 最终结果：[result.json](evidence/2026-12-31-autopilot-linksys-jnap/autopilot/result.json)
- 阶段记录：[job.json](evidence/2026-12-31-autopilot-linksys-jnap/autopilot/job.json)
- JNAP 映射：[cve-mapping.json](evidence/2026-12-31-autopilot-linksys-jnap/autopilot/cve-mapping.json)
- JNAP probe：[probe.json](evidence/2026-12-31-autopilot-linksys-jnap/autopilot/probe.json)
- 动态结果：[results.json](evidence/2026-12-31-autopilot-linksys-jnap/autopilot/dynamic/results.json)
- 判定摘要：[summary.json](evidence/2026-12-31-autopilot-linksys-jnap/autopilot/dynamic/summary.json)
- API 自动发现结果：[result.json](evidence/2026-12-31-autopilot-linksys-jnap/adapter-discovery/result.json)
- API 生成的 adapter：[accepted-adapter.json](evidence/2026-12-31-autopilot-linksys-jnap/adapter-discovery/accepted-adapter.json)
- 自动发现 token 记录：[repair-ledger.json](evidence/2026-12-31-autopilot-linksys-jnap/adapter-discovery/repair-ledger.json)
- Lua 扫描：[multi-scan_lua.json](evidence/2026-12-31-autopilot-linksys-jnap/autopilot/multi-scan_lua.json)

上一轮缺口记录见 [Linksys autopilot 缺口测试](2026-12-31-Linksys-Autopilot-Gap-Test.md)。
同一 CVE 的 MX6200 1.0.14.216738（8086 端口与认证 seed）结果见
[MX6200 JNAP 闭环](2027-01-01-MX6200-JNAP-Autopilot-Pass.md)。
