# 2026-12-31 多固件静态→动态测试最终报告

## 1. 范围与结论

本轮目标是在 TEW818 之外完成多个固件的静态→动态测试、CVE/truth 核对、工具修复与证据提交。已完成的目标：

| 目标 | 版本 | 静态/语料 | 动态 | 结果 |
|---|---|---|---|---|
| TRENDnet TEW-818DRU | 1.0.14.6 | fresh multi-scanner 181 候选；full Study 181/181；4 keep / 6 queue | 13 records / 15 chains | 1 个新崩溃候选 `sub_3FF50`（认证后缺 `WPSTimeout` 的 NULL 解引用）；已知 CVE-2025-2958 单独复现（未认证连接挂起） |
| Edimax BR-6478AC V2 | 1.23 | fresh multi-scanner 141 候选；动态使用历史 138 份 full-static reports（32 keep / 34 review / 71 unresolved / 1 demoted；63 dynamic queue） | 原始 replay 63 records / 8 positive；补充定向探测 +10 positive 函数 | truth 6/6；V2 产品字符串相关 CVE 6/6 有动态证据；关联 BR-6478AC 1.23 CVE 13 条有动态证据；共享 `websRedirect` 溢出发现；合计 19 条 CVE、18 个 positive 函数 |
| Linksys MBE7000 | 1.0.14.216607 | fresh multi-scanner jnap/lighttpd 各 2 候选（0 keep）；Lua 185 文件 / 22 候选 | runtime-assisted 最小 JNAP 运行时；CVE-2026-155219 schema 验证；22/22 候选 disposition | 无动态 RCE positive；CVE-2026-155219 公开字符串 PoC 未复现；`jnap` C 0-chain 候选已核查为主入口/认证 helper |
| Linksys MX6200 | 1.0.14.216738 | fresh multi-scanner jnap/lighttpd 各 2 候选（0 keep）；Lua 185 文件 / 22 候选 | 同族最小 JNAP 运行时；认证、CVE action 与额外候选验证 | 与 MBE7000 同源 JNAP/Lua；无动态 RCE positive；CVE-2026-155219 字符串 PoC 被 schema 拒绝 |

## 2. 详细报告

- [TEW818 报告](2026-12-31-TEW818-Full-Static-Dynamic-And-New-Crash.md)
- [Edimax 报告](2026-12-31-Edimax-BR6478ACV2-Full-Dynamic-Replay-And-New-Crashes.md)
- [Linksys MBE7000/MX6200 报告](2026-12-31-Linksys-MBE7000-MX6200-Static-And-Lua-Report.md)
- [多固件进展汇总](2026-12-31-Multi-Firmware-Progress-Summary.md)

证据目录：

- [TEW818 证据](evidence/2026-12-31-tew818-fulltest)
- [Edimax 证据](evidence/2026-12-31-edimax-dynamic-replay)
- [Linksys 证据](evidence/2026-12-31-linksys-mbe7000-mx6200-static)

## 3. Edimax：CVE、truth 与新发现

### 3.1 truth 与原始 replay

- 原始 63-record replay：**8 positive**，truth **6/6**（`formAccept`、`formL2TPSetup`、`formPPTPSetup`、`formStaDrvSetup`、`mp`、`stainfo`）。
- verdict totals：`dynamic_confirmed=2`、`dynamic_crash=7`、`dynamic_unverified=45`、`dynamic_no_crash=60`；36 次服务重启，约 1760 秒。

### 3.2 V2 产品字符串 CVE（6/6 动态证据）

- `CVE-2026-12806` `formWlSiteSurvey`：`done=1` + 长 `selSSID` → SIGSEGV；2048B 3/3。
- `CVE-2026-12807` `setWAN`：`wanMode=2/3/6` + `$()`/反引号 payload → marker；3/3（pppUserName）。
- `CVE-2026-12808` `stainfo`：原 replay `dynamic_confirmed`。
- `CVE-2026-12809` `wiz_5in1_redirect`：`updateLogInPw_page=1` + `newpass` payload → marker；3/3。
- `CVE-2026-12810` `mp`：原 replay `dynamic_crash`。
- `CVE-2026-129250` `formPPTPSetup`：NVD 描述为 BR6478ACV2 1.23；原 replay `dynamic_crash`。

### 3.3 BR-6478AC 1.23 关联 CVE（13 条动态证据）

`CVE-2026-9440`（formAccept）、`9441`（formiNICbasic rootAPmac）、`9442`（formiNICSiteSurvey selSSID）、`9443`（formL2TPSetup）、`10125`（formPPPoESetup pppUserName）、`10127`（formStaDrvSetup）、`10163`（formUSBAccount UserName/Password）、`10164`（formUSBFolder ShareName/SelectName）、`10165`（formWanTcpipSetup pppUserName）、`10166`（formWlbasic rootAPmac）、`147356`（setWAN pptpIPAddr/L2TPIPAddr）、`147357`（formWlbasic pskValue）、`147358`（formiNICbasic pskValue）。

合计 **19 条 CVE、18 个 positive 函数**（原 replay 8 + 补充 10）。

### 3.4 共享 `websRedirect` URL 缓冲区溢出（未分配 CVE）

原 replay 的 `formiNICWpsEnable` / `formAPModeSwitch` 两个 truth 外 positive 均通过 `wlan-url -> websRedirect -> send_r_moved_perm` 触发；进一步测试 `wiz_5in1_redirect`（`submiturl`）和 `formTriggerPort`（`submit-url`）也出现相同崩溃：

- **201B 正常；202B+ 崩溃**（202B SIGSEGV、203B SIGILL、204–256B SIGSEGV；512B 在 wlan-url 入口 3/3）。
- GOT 解析确认 `websRedirect (0x414bb0)` 调用 `send_r_moved_perm (0x41051c)`；反汇编记录见 [send_r_moved_perm-disassembly-notes.md](evidence/2026-12-31-edimax-dynamic-replay/send_r_moved_perm-disassembly-notes.md)。
- 目前是**认证后崩溃候选**，未证明控制流劫持或 RCE；NVD 未查到对应条目。

### 3.5 未验证/边界

- `CVE-2026-10126`（`formQoS` / `selSSID`）：NVD 映射与 V2 1.23 不一致；`formQoS` 的 45 个 `websGetVar` 调用均无 `selSSID`，唯一 `selSSID` 字符串属于 site-survey；保持 unverified。
- `CVE-2025-14092/14093/14094`（`sub_416898`/`sub_416990`/`sub_44CCE4`）属于 BR-6478AC V3 1.0.15，非 V2 目标。
- Edimax fresh multi-scanner 141 候选已完成；fresh full Study 只跑了 8/141 后停止，动态复验使用历史 138 份 full-static reports。严格 fresh full Study 尚未完成。

## 4. Linksys：JNAP/Lua 与共享 C 静态结论

### 4.1 运行时与 CVE-2026-155219

- 原版 `usr/sbin/jnap` 在 chroot + `qemu-arm-static` + 最小 lighttpd + syscfg + syseventd 中运行；`CheckAdminPassword3(admin)` 通过。
- `nodes/setup/StopBlinkingNodeLed`：整数 `delayTimer` 0/1 → `OK`；字符串/注入 `_ErrorInvalidInput`；未认证 `_ErrorUnauthorized`；无 marker。
- CVE-2026-155219 公开字符串 PoC 在 MBE7000/MX6200 1.0.14 未复现：HDK schema 强制整数。
- MX6200 原版 `jnap` 需要 seed `admin_auth_failed_limit=5` 与 `jnap_auth_failed_attempts=0` 才能通过其认证预检查；属于最小运行时初始化差异，不是漏洞。

### 4.2 22/22 Lua 候选 disposition

- 10 schema 拒绝、3 `SmartConnectConfigure` shellEscape 安全、1 `RequestSysinfoData2` whitelist、2 master-mode 阻断、1 CVE schema 阻断、5 破坏性动作未运行。
- 无新增命令注入/RCE；完整逐条映射见 [lua-candidate-disposition.json](evidence/2026-12-31-linksys-mbe7000-mx6200-static/lua-candidate-disposition.json)。

### 4.3 `jnap` C 0-chain

`sub_11B3C`/`sub_11A90` 是 `__noreturn` CGI 主入口；`sub_12C40`/`sub_12B94` 是管理员认证/固定 `/usr/bin/cryptpw` 辅助例程。它们不是 HTTP handler，0-chain 不代表漏掉可直接从请求触发的 C 漏洞。见 [jnap-c-static-zero-chain-analysis.md](evidence/2026-12-31-linksys-mbe7000-mx6200-static/jnap-c-static-zero-chain-analysis.md)。

## 5. 工具修复

1. TEW818 轮：多段 ELF VA span、ARM32 直接/多跳调用追踪、页面数据表端点、stripped 哈希 getter、格式字符串变量匹配、动态无 HTTP 响应/错误页处理、unverified 后服务重启。
2. `multi_scanner` 新增可选 `lua` 类，将 `lua_script_scan` 接入统一扫描输出。
3. `guard_fields` 扩展：
   - `websGetVar` truthy/数值 selector、`atoi` 数值比较、`source_param` 无 `arguments`；
   - `flow.breakpoints` 条件；
   - `if (*alias)` / `if (!*alias || ...)`、`_BYTE *` 赋值别名；
   - `pseudocode_from_state()` 从 `state.json` 完整伪代码提取 selector，并接入 `dynamic_guard_probe`。
4. 修复后测试：`test_guard_fields` 13 tests OK；`test_dynamic_guard_probe`+`test_guard_fields` 15 tests OK；全量 **935 tests OK（skipped=10）**。

端到端回归：`formUSBAccount` chain 4 原先 `dynamic_unverified`，guard probe 自动恢复 `addFolder`/`editFolder` 后以 200B `UserName` 得到 `dynamic_crash` positive，见 [formUSBAccount-guard-probe.json](evidence/2026-12-31-edimax-dynamic-replay/formUSBAccount-guard-probe.json)。

## 6. 提交与可复现性

最终远程 `main`：`d859878`（`origin/main` 同步）。关键提交序列：

- `6b77202` TEW818 full static-to-dynamic test and general analysis fixes
- `286d262` Validate Linksys MBE7000/MX6200 JNAP runtime and CVE schema behavior
- `2fd4f7a` Test Edimax BR-6478AC V2 dynamic replay and Linksys MBE7000/MX6200 static/Lua
- `444ca61` Confirm Edimax V2 known CVEs dynamically and recover selector fields
- `7dab8a8` Expand Edimax V2 dynamic CVE validation to related handlers and overflows
- `1348e77` Confirm Edimax pskValue overflows and complete related CVE coverage
- `172cdd9` Clarify V3 scope for Edimax 2025 sub_* CVEs
- `6d31f62` Attribute Edimax crash candidates to shared websRedirect URL overflow
- `418fb86` Disassemble send_r_moved_perm for shared redirect overflow root cause
- `63d7889` Map all 22 Linksys Lua/JNAP candidates and record dynamic dispositions
- `d3fbc42` Recover guard selectors from full state.json pseudocode
- `2fe793c` Record end-to-end guard probe positive on Edimax formUSBAccount
- `4962c82` Analyze Linksys jnap zero-chain candidates as non-handler main/auth helpers
- `d859878` Document formQoS NVD mapping mismatch for CVE-2026-10126

测试日志：[full-test-suite-round9.log](evidence/2026-12-31-edimax-dynamic-replay/full-test-suite-round9.log)。VM 上临时 rootfs/运行时/进程与 marker 已清理；证据已复制到仓库。

## 7. 限制与未完成项

- **Edimax fresh full Study**：当前动态基于历史 138 份 full-static reports；fresh multi-scanner 141 候选已完成，但 fresh full Study 未完成。
- **共享 redirect 溢出**：已确认共享根因、可达入口、精确 201B/202B+ 边界与 `send_r_moved_perm` 反汇编路径，但精确栈槽位/可控返回地址/RCE 未证明。
- **`CVE-2026-10126`**：V2 1.23 的 `formQoS`/`selSSID` 映射不匹配，保持 unverified。
- **Linksys**：5 个破坏性动作未运行；WAN/master 状态依赖路径在最小运行时未进入 sink；JNAP/Lua 结果主要是 MBE7000 + MX6200 sibling 验证，没有独立 truth 集。
- **工具角色标注**：`jnap` 主入口/认证 helper 的候选角色过滤仍是后续静态工具改进项。
