# 2026-12-31 多固件测试进展汇总

## 已完成 / 进行中

| 固件 | 版本 | 静态 | 动态 | 主要结果 |
|---|---|---|---|---|
| TRENDnet TEW-818DRU | 1.0.14.6 | fresh multi-scanner + 181/181 full Study，**4 keep / 6 queue** | 13 records，**1 positive (`sub_3FF50` dynamic_crash)** | TEW818 认证后缺 `WPSTimeout` NULL 解引用崩溃候选；已知 CVE-2025-2958 单独复现 |
| Edimax BR-6478AC V2 | 1.23 | fresh multi-scanner 141 候选；动态使用历史 138 份 full-static（32 keep / 63 queue） | 63 records，**8 positive**，truth **6/6**；补充定向探测再确认 10 个 positive 函数，union **18 positive / 19 CVE** | 共享 `websRedirect -> send_r_moved_perm (0x41051c)` URL 溢出（201B 正常、202B+ 崩溃）至少由 `formiNICWpsEnable`、`formAPModeSwitch`、`wiz_5in1_redirect`、`formTriggerPort` 触发；NVD V2 相关 **6/6 CVE** 均有动态证据；另 13 条 `BR-6478AC 1.23` 关联 CVE 在 V2 上复现（site survey、USB 两函数、`formWlbasic`/`formiNICbasic` 命令注入与 `pskValue` 溢出、`formPPPoESetup`、`formWanTcpipSetup`、`setWAN` 地址溢出等） |
| Linksys MBE7000 | 1.0.14.216607 | fresh multi-scanner jnap/lighttpd + Lua；各 2 C 候选，0 keep | **partial**：runtime-assisted JNAP，原版 `jnap`；认证与 CVE action 已测 | Lua 22 候选；CVE-2026-155219 字符串/注入被 HDK schema 拒绝，未复现；额外候选注入也被拒绝；C 静态 `jnap` 0 chains 缺口 |
| Linksys MX6200 | 1.0.14.216738 | fresh multi-scanner jnap/lighttpd + Lua；各 2 C 候选，0 keep | **partial**：runtime-assisted JNAP，原版 `jnap`（seed `admin_auth_failed_limit`）；认证与 CVE action 已测 | 同 MBE7000：整数 `delayTimer` OK，字符串/注入被 schema 拒绝，未复现 CVE-2026-155219；未穷尽 22 个 Lua 候选 |

## 报告

- [TEW818 完整报告](2026-12-31-TEW818-Full-Static-Dynamic-And-New-Crash.md)
- [Edimax 动态复验报告](2026-12-31-Edimax-BR6478ACV2-Full-Dynamic-Replay-And-New-Crashes.md)
- [Linksys MBE7000/MX6200 静态、Lua 与 JNAP 动态报告](2026-12-31-Linksys-MBE7000-MX6200-Static-And-Lua-Report.md)

## 工具修复

- TEW818 轮：多段 ELF 镜像、ARM32 路由调用追踪、页面数据表端点、stripped 哈希 getter、格式字符串变量匹配、动态无 HTTP 响应降为 unverified、错误页重打保留认证、unverified 后重启服务。
- 上轮：`multi_scanner` 新增可选 `lua` 类，将 `lua_script_scan` 结果接入统一扫描输出；新增单元测试。Linksys JNAP 动态阶段未改源码，完成的是最小运行时/认证 bootstrap 与 schema 行为验证。
- 本轮：`guard_fields` 扩展支持 `websGetVar` 布尔/数值 selector、`atoi` 数值比较、`source_param` 无 `arguments`、以及 `flow.breakpoints` 中的条件代码；在真实 Edimax report 上恢复出 `done`、`wanMode`（含 2/3/6）和 `updateLogInPw_page`；新增单元测试。

## 待办

1. Edimax：对两个新候选做精确边界/内存布局/可利用性确认；V2 6 条及关联 13 条 CVE 已有动态证据，继续处理 `formQoS`（CVE-2026-10126）；2025 `sub_*` 三条属于 BR-6478AC V3 1.0.15，需另取 V3 固件才能覆盖；把 `addFolder`、`doConnectTest` 等完整伪代码 selector 恢复并重跑 guard probe/主 replay；如要求严格 fresh，重跑 141 候选 full Study。
2. Linksys：最小 JNAP 运行时和认证已打通，选定 action 已测；继续补 Lua 候选 → JNAP action/schema 映射，测试其余非破坏性候选，并检查 `jnap` 0-chain 静态缺口；当前动态结果不覆盖 22 个候选全集。
3. 如要求严格 fresh：Edimax 需用当前代码重新完成 141 候选 full Study；当前 Edimax 动态复验使用历史 full-static reports。
