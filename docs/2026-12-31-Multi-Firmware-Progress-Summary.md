# 2026-12-31 多固件测试进展汇总

## 已完成 / 进行中

| 固件 | 版本 | 静态 | 动态 | 主要结果 |
|---|---|---|---|---|
| TRENDnet TEW-818DRU | 1.0.14.6 | fresh multi-scanner + 181/181 full Study，**4 keep / 6 queue** | 13 records，**1 positive (`sub_3FF50` dynamic_crash)** | TEW818 认证后缺 `WPSTimeout` NULL 解引用崩溃候选；已知 CVE-2025-2958 单独复现 |
| Edimax BR-6478AC V2 | 1.23 | fresh multi-scanner 141 候选；动态使用历史 138 份 full-static（32 keep / 63 queue） | 63 records，**8 positive**，truth **6/6** | 新候选 `formiNICWpsEnable`、`formAPModeSwitch`（512B `wlan-url` SIGSEGV，3/3 重复）；NVD 已知 V2 CVE 有 3 个函数 unverified |
| Linksys MBE7000 | 1.0.14.216607 | fresh multi-scanner jnap/lighttpd + Lua；各 2 C 候选，0 keep | 未运行（JNAP 运行时/认证未打通） | Lua 22 候选，含 CVE-2026-155219；C 静态 `jnap` 0 chains 缺口 |
| Linksys MX6200 | 1.0.14.216738 | fresh multi-scanner jnap/lighttpd + Lua；各 2 C 候选，0 keep | 未运行（同族运行时/认证未打通） | Lua 22 候选，含 CVE-2026-155219；与 LN1400/MBE7000 schema 共享 |

## 报告

- [TEW818 完整报告](2026-12-31-TEW818-Full-Static-Dynamic-And-New-Crash.md)
- [Edimax 动态复验报告](2026-12-31-Edimax-BR6478ACV2-Full-Dynamic-Replay-And-New-Crashes.md)
- [Linksys MBE7000/MX6200 静态与 Lua 报告](2026-12-31-Linksys-MBE7000-MX6200-Static-And-Lua-Report.md)

## 工具修复

- TEW818 轮：多段 ELF 镜像、ARM32 路由调用追踪、页面数据表端点、stripped 哈希 getter、格式字符串变量匹配、动态无 HTTP 响应降为 unverified、错误页重打保留认证、unverified 后重启服务。
- 本轮：`multi_scanner` 新增可选 `lua` 类，将 `lua_script_scan` 结果接入统一扫描输出；新增单元测试。

## 待办

1. Edimax：对两个新候选做精确边界/内存布局/可利用性确认；补全 27 个 unverified 函数的字段与重试策略，尤其是 3 个 NVD V2 CVE 函数。
2. Linksys：打通 MBE7000/MX6200 的 lighttpd + JNAP 动态运行时（syscfg/syseventd/LD_LIBRARY_PATH），再测试 22 个 Lua 候选；检查 `jnap` 0-chain 静态缺口。
3. 如要求严格 fresh：Edimax 需用当前代码重新完成 141 候选 full Study；当前 Edimax 动态复验使用历史 full-static reports。
