# DIR-816L v13：child SIGSEGV monitor + authcgi recipe + cookie fix → 5/6

日期：2026-12-27（新长期目标 Round 1）。

## 从 v11 到 v13

- v11：3/6 = 50%（genacgi_main, soapcgi_main, ssdpcgi_main）；missing
  authenticationcgi_main, scandir_main, sub_40F700
- v13：**5/6 = 83.3%**；**native 5/5 = 100%**；missing 仅 harness-assisted sub_40F700
- elapsed 37.4s（因 child SIGSEGV 检测每请求等待窗最多2s；v11旧值是6.2s）
- 无 tool_only；无完整负例 truth，不声称 precision

## v13 逐函数

- ssdpcgi_main: dynamic_confirmed 2（两链 exec-confirmed）
- genacgi_main: dynamic_confirmed 1 + dynamic_crash 1（sprintf overflow 也被抓到）
- soapcgi_main: dynamic_confirmed 1 + dynamic_crash 1
- scandir_main: dynamic_crash 1（真实 uid 后 en overflow SIGSEGV）+ dynamic_unverified 1
- authenticationcgi_main: dynamic_crash 1（1200B password GET）
- sub_40F700: dynamic_unverified 1（harness-only，仍缺失）

## 本轮修复

1. **external service child SIGSEGV 检测**
   - ServiceSession 新增 child_signal_monitor：external service 的 listener pid attach
     `strace -f -p PID -s100 -e trace=wait4`
   - 每个请求窗口读 trace 增量，识别 SIGSEGV/SIGBUS/SIGABRT/SIGILL/SIGFPE，
     命中返回 crash + signal (不把仍活的 httpd 主进程标死)
   - profile DIR816L 开启 child_signal_monitor=true；auto_loop/CLI 可传
   - A1 的问题不只是 auth：genacgi/soap 的 overflow 分支也从 no_crash→dynamic_crash
2. **authenticationcgi_main raw_http recipe**
   - `GET /authentication.cgi?id=admin&password=<1200x A>`（总 path 1238B）
   - report source_param 为空，故 match 用 unique handler+chain（authenticationcgi_main, chain0）
   - 需 symlink htdocs/web/authentication.cgi -> /htdocs/cgibin（当前 rootfs 已满足）
3. **Cookie 占位符修复（scandir 最终命中的关键）**
   - 之前 `ServiceSession.request` 对已有 Cookie 曾 `旧cookie; self.cookie` 追加
     导致发送 `uid=<portal_session_uid>; uid=REAL`
   - 改为 `<portal_session_uid>` 直接替换为真实 uid；scandir 的 auth_flow 才真正生效
   - v12（child monitor + auth recipe 但 cookie 未修）4/6：authentication 命中，scandir 仍 no-crash
   - v13（cookie 修后）5/6：scandir crash

## 证据

- docs/evidence/2026-12-27-dir816l-v13/batch-summary.json
- docs/evidence/2026-12-27-dir816l-v13/batch.log
- docs/evidence/2026-12-27-dir816l-v13/comparison.json
- 旧 v11 对照: docs/2026-12-27-DIR816L-AutoBatch-Baseline.md
