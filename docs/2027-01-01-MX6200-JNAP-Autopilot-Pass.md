# Linksys MX6200 1.0.14.216738：JNAP/Lua 新固件 autopilot 闭环

日期：2027-01-01  
目标：Linksys MX6200 `1.0.14.216738`  
CVE：`CVE-2026-155219`，JNAP `StopBlinkingNodeLed` / `setup.lua` / `delayTimer`  
架构：ARM32 little-endian，IDA32；服务为 lighttpd + `jnap`，端口 **8086**

## 1. 结论

- **不传 `--adapter`、关闭旧 hints** 的 `agent.py autopilot` 端到端完成。
- API 自动发现 adapter：**2 轮、66.7 秒、accepted**；repair 记录 1 次调用、30,760 tokens；
  `runtime_profiles_used=1`、`profile_assisted=true`、`auto_hints_used=false`。
- 最终动态判定：**`dynamic_no_crash`**。
  - control：`{"result": "OK"}`，健康检查前后均正常；
  - trigger：3/3 返回 `_ErrorInvalidInput`（`Invalid string member value for element "delayTimer"`）；
  - marker 未创建，无崩溃。
- 结果与 MBE7000 一致：HDK schema 在进入 Lua `os.execute` 前把 `delayTimer` 强制为整数；
  字符串注入 payload 不构成 RCE 复现。

## 2. 最终结果

| 阶段 | 结果 | 关键证据 |
|---|---|---|
| static_scan | completed | C source-sink 去重后 2；Lua sink 22 |
| cve_mapping | completed | `mode=jnap`；action `nodes/setup/StopBlinkingNodeLed`；绑定 1 个 Lua 候选 |
| study | completed | Lua Study：`_M.stopBlinkingNodeLed`，`setup.lua:535`，`delayTimer`，`os.execute` |
| probe | completed | JNAP probe：`POST /JNAP/`；trigger `{"delayTimer": "0; touch /tmp/linksys_cve_2026_155219_marker;#"}`；control `{"delayTimer": 0}` |
| adapter | accepted | API 自动发现 `mx6200_lighttpd_jnap_admin_bootstrap`；2 轮 accepted |
| dynamic | completed | `dynamic_no_crash`；control OK；3/3 schema 拒绝；无 marker |
| overall | **dynamic_no_crash** | 不是 RCE positive，也不是动态未验证 |

动态响应：

| 用例 | HTTP | body | marker |
|---|---|---|---|
| control | 200 | `{"result": "OK"}` | — |
| trigger-1 | 200 | `_ErrorInvalidInput`，`delayTimer` | 不存在 |
| trigger-2 | 200 | 同上 | 不存在 |
| trigger-3 | 200 | 同上 | 不存在 |

`classify_dynamic` 记录：`control_ok=true`、`healthy_triggers=3`、
`schema_rejected_cases=3`、`auth_rejected_cases=0`、`unknown_action_cases=0`、
`trigger_markers=0`、`trigger_crashes=0`。

## 3. 本次修复的 MX6200 适配与通用缺口

1. **MX6200 认证 seed**
   - MX6200 的原始 `jnap` 在 `admin_auth_failed_limit` 与
     `jnap_auth_failed_attempts` 未初始化时会因 `atoi` 为 0 提前拒绝 `admin:admin`；
   - profile 现在显式要求 `chroot_exec /sbin/syscfg set admin_auth_failed_limit 5`，
     启动 `syseventd` 后等待 `/tmp/var/run/syseventd.pid`，再执行
     `chroot_exec /sbin/sysevent set jnap_auth_failed_attempts 0`。
2. **linksys_unlock.lua 写入缺失**
   - 之前的 API proposal 只执行 `/usr/bin/lua /tmp/linksys_unlock.lua`，忘记先写文件，导致
     `cannot open /tmp/linksys_unlock.lua`；
   - profile 现在给出完整的 `write_text` 内容，并明确要求“先写后执行”。
3. **lighttpd CGI 配置**
   - 曾生成 `cgi.assign = ( "/JNAP/" => "" )` 的配置，结果 `/JNAP/` 返回 ELF 静态字节，
     没有执行 `jnap`；
   - profile 现在要求 `cgi.assign = ( ".cgi" => "" )`、`index-file.names = ( "index.cgi", "index.html" )`，
     并提示 `/JNAP/` 应返回 JNAP JSON 而不是 ELF。
4. **JNAP 验收防误判**
   - 对 `CheckAdminPassword3` 的 adapter，`derive_acceptance()` 现在除了 HTTP 200，
     还要求响应体包含 `isPasswordValid`；
   - 静态 ELF 响应即使返回 200 也会被拒绝，避免把“返回了二进制文件”误判为 accepted。
5. **Composer / Repair 预算**
   - 提高 adapter composer 最小输出到 12,000 tokens；
   - repair 最大输出到 12,000 tokens，总预算 180,000；
   - 动态阶段远程 runner 超时从 300 秒提高到 600 秒。
6. **测试**
   - 新增/更新 MX6200 seed、sysevent 等待、JNAP 验收和配置 profile 测试。
   - 全量测试：**976 tests OK（skipped=10）**。

## 4. API 驱动执行

```powershell
$env:MANGO_VM_SUDO_PASSWORD = '<VM sudo password>'
python -X utf8 agent.py autopilot `
  --outdir runs\autopilot-mx6200-jnap-v8 `
  --rootfs D:\chatgpt\cross-fw\linksys-mx6200\rootfs `
  --binary D:\chatgpt\cross-fw\linksys-mx6200\rootfs\usr\sbin\jnap `
  --ssh-target vboxuser@192.168.56.101 --ssh-key runs\pilot-vm\id_ed25519 `
  --remote-rootfs /home/vboxuser/mx6200-autopilot-rootfs `
  --remote-workdir /home/vboxuser/mango-autopilot/pilot-mx6200-jnap-v8 `
  --cve CVE-2026-155219 --chain-engine auto
```

自动发现实际结果：

- adapter：`mx6200_lighttpd_jnap_admin_bootstrap`
- acceptance：`http_last_status=200` + `http_body_contains isPasswordValid`
- runtime repair：2 轮、66.7s、1 次调用、30,760 tokens
- `runtime_profiles_used=1`；`auto_hints_used=false`；`support_profile_used=false`
- 模型生成的 mapping、probe、adapter 均通过确定性校验；动态请求由 VM runner 执行。

## 5. 可靠性记录与剩余风险

1. **自动发现仍有模型波动**
   - 本轮多次尝试中，Composer/Repair 曾因 JSON 输出截断失败；提高预算并修正 profile 后，
     v8 在 2 轮内 accepted。
   - 自动发现不是“每次一把过”，仍建议保留已验证 accepted adapter 作为故障回退。
2. **SysV shared memory 残留**
   - MX6200 的 `syscfg` 会创建 SysV 共享内存段；仅重建 rootfs 不会清理宿主内核中的旧段。
   - 本轮在干净 rootfs + 清除 root 所有、`nattch=0` 的共享内存段后完成 v8；后续应把
     这项清理纳入 adapter/runner 的自动生命周期。
3. **Study**
   - Lua Study 已绑定 `setup.lua:535` 的候选；动态确认仍依赖 `_ErrorInvalidInput` 响应，
     不是 RCE marker。
4. **证据口径**
   - 结果为 runtime-assisted `chroot + qemu-arm`，不等同于物理 MX6200 真机复验；
   - IDA GUI + MCP 仍是人工前置。
5. 仅验证 CVE-2026-155219 的 `delayTimer` 路径，没有重新验证 MX6200 的其它 Lua 候选。

## 6. 证据索引

- 最终结果：[result.json](evidence/2027-01-01-autopilot-mx6200-jnap/autopilot/result.json)
- 阶段记录：[job.json](evidence/2027-01-01-autopilot-mx6200-jnap/autopilot/job.json)
- CVE 映射：[cve-mapping.json](evidence/2027-01-01-autopilot-mx6200-jnap/autopilot/cve-mapping.json)
- JNAP probe：[probe.json](evidence/2027-01-01-autopilot-mx6200-jnap/autopilot/probe.json)
- 动态结果：[results.json](evidence/2027-01-01-autopilot-mx6200-jnap/autopilot/dynamic/results.json)
- 判定摘要：[summary.json](evidence/2027-01-01-autopilot-mx6200-jnap/autopilot/dynamic/summary.json)
- API 自动发现结果：[result.json](evidence/2027-01-01-autopilot-mx6200-jnap/adapter-discovery/result.json)
- API 生成的 adapter：[accepted-adapter.json](evidence/2027-01-01-autopilot-mx6200-jnap/adapter-discovery/accepted-adapter.json)
- repair token 记录：[repair-ledger.json](evidence/2027-01-01-autopilot-mx6200-jnap/adapter-discovery/repair-ledger.json)

相关报告：

- [Linksys MBE7000 JNAP 闭环](2026-12-31-Linksys-JNAP-Autopilot-Pass.md)
- [D-Link M60 CVE-2026-152164 闭环](2026-12-31-M60-CVE-2026-152164-Autopilot.md)
