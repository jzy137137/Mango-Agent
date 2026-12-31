# 2026-12-31 多固件测试进展汇总

## 已完成 / 进行中

| 固件 | 版本 | 静态 | 动态 | 主要结果 |
|---|---|---|---|---|
| TRENDnet TEW-818DRU | 1.0.14.6 | fresh multi-scanner + 181/181 full Study，**4 keep / 6 queue** | 13 records，**1 positive (`sub_3FF50` dynamic_crash)** | TEW818 认证后缺 `WPSTimeout` NULL 解引用崩溃候选；已知 CVE-2025-2958 单独复现 |
| Edimax BR-6478AC V2 | 1.23 | fresh multi-scanner 141 候选；动态使用历史 138 份 full-static（32 keep / 63 queue） | 63 records，**8 positive**，truth **6/6**；补充定向探测再确认 10 个 positive 函数，union **18 positive / 19 CVE** | 共享 `websRedirect -> send_r_moved_perm (0x41051c)` URL 溢出（201B 正常、202B+ 崩溃）至少由 `formiNICWpsEnable`、`formAPModeSwitch`、`wiz_5in1_redirect`、`formTriggerPort` 触发；NVD V2 相关 **6/6 CVE** 均有动态证据；另 13 条 `BR-6478AC 1.23` 关联 CVE 在 V2 上复现（site survey、USB 两函数、`formWlbasic`/`formiNICbasic` 命令注入与 `pskValue` 溢出、`formPPPoESetup`、`formWanTcpipSetup`、`setWAN` 地址溢出等） |
| Linksys MBE7000 | 1.0.14.216607 | fresh multi-scanner jnap/lighttpd + Lua；各 2 C 候选，0 keep | **partial**：runtime-assisted JNAP，原版 `jnap`；认证、CVE action 与 22 候选 disposition 已完成 | **22/22 Lua 候选有 action 映射/disposition**（10 schema 拒绝、3 shellEscape 安全、1 sysinfo 白名单、2 master-mode 阻断、1 CVE schema 阻断、5 破坏性未运行）；无新增 RCE；CVE-2026-155219 字符串/注入被 HDK schema 拒绝，未复现；`jnap` 0-chain 候选已核查为 CGI 主入口/认证 helper，非 HTTP handler |
| Linksys MX6200 | 1.0.14.216738 | fresh multi-scanner jnap/lighttpd + Lua；各 2 C 候选，0 keep | **partial**：runtime-assisted JNAP，原版 `jnap`（seed `admin_auth_failed_limit`）；认证、CVE action 与候选探测已完成 | 同 MBE7000：整数 `delayTimer` OK，字符串/注入被 schema 拒绝，未复现 CVE-2026-155219；22 候选 disposition 以 MBE7000 为主（同源 Lua/lib），MX6200 额外验证同族关键 action |

## 报告

- [TEW818 完整报告](2026-12-31-TEW818-Full-Static-Dynamic-And-New-Crash.md)
- [Edimax 动态复验报告](2026-12-31-Edimax-BR6478ACV2-Full-Dynamic-Replay-And-New-Crashes.md)
- [Linksys MBE7000/MX6200 静态、Lua 与 JNAP 动态报告](2026-12-31-Linksys-MBE7000-MX6200-Static-And-Lua-Report.md)
- [多固件最终汇总报告](2026-12-31-Multi-Firmware-Final-Report.md)

## 工具修复

- TEW818 轮：多段 ELF 镜像、ARM32 路由调用追踪、页面数据表端点、stripped 哈希 getter、格式字符串变量匹配、动态无 HTTP 响应降为 unverified、错误页重打保留认证、unverified 后重启服务。
- 上轮：`multi_scanner` 新增可选 `lua` 类，将 `lua_script_scan` 结果接入统一扫描输出；新增单元测试。Linksys JNAP 动态阶段未改源码，完成的是最小运行时/认证 bootstrap 与 schema 行为验证。
- 本轮：`guard_fields` 扩展支持 `websGetVar` 布尔/数值 selector、`atoi` 数值比较、`source_param` 无 `arguments`、以及 `flow.breakpoints` 中的条件代码；在真实 Edimax report 上恢复出 `done`、`wanMode`（含 2/3/6）和 `updateLogInPw_page`；新增单元测试。
- 继续扩展：`guard_fields` 增加 `if (*alias)` / `if (!*alias || ...)`、`_BYTE *` 赋值别名，以及 `pseudocode_from_state()` 从 `state.json` 完整伪代码恢复 selector；`dynamic_guard_probe` 自动加载 `state.json`。真实 Edimax report+state 上恢复出 `addFolder`/`editFolder`、`doConnectTest`；新增 3 个测试，全量 **935 tests OK（skipped=10）**。
- 端到端回归：`formUSBAccount` 的 chain 4 原先 `dynamic_unverified`，guard probe 自动恢复 `addFolder`/`editFolder` 后以 200B `UserName` 得到 `dynamic_crash` positive。

## 待办

1. Edimax：`CVE-2026-10126`（`formQoS`/`selSSID`）经核对为 NVD 映射与 V2 1.23 不一致（`formQoS` 的 45 个 `websGetVar` 无 `selSSID`）；2025 `sub_*` 三条属于 BR-6478AC V3 1.0.15，需另取 V3 固件才能覆盖；`addFolder`/`doConnectTest` 等完整伪代码 selector 已可自动恢复，guard probe 单函数端到端已 positive，后续重跑主 replay；如要求严格 fresh，重跑 141 候选 full Study。
2. Linksys：最小 JNAP 运行时、认证、22 条 Lua 候选 action 映射与非破坏性 disposition 已完成；`jnap` 0-chain 候选已核查为主入口/认证 helper（非 handler，未发现直接 C 漏洞），后续工具可加角色标注；继续处理 5 个破坏性/状态依赖路径（需真实 master/WAN 或受控状态）。
3. 如要求严格 fresh：Edimax 需用当前代码重新完成 141 候选 full Study；当前 Edimax 动态复验使用历史 full-static reports。
