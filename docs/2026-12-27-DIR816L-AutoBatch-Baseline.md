# DIR-816L 2.06.B01 最终自动对照：3/6 = 50%（native 3/5 = 60%）

日期：2026-12-27（长期目标 Round 7）。

## 口径

- 旧 ledger：8 个 triggered CVE，handler 去重 **6 unique functions**
  - native 5: authenticationcgi_main, soapcgi_main, genacgi_main, scandir_main, ssdpcgi_main
  - harness-assisted 1: sub_40F700
- v11 是同一批 6 个 report 的一次完整 run。用目录前缀确定执行顺序
  (ssdp→gena→soap→scandir→auth→sub)，因为 rcS 外部服务可能被后段请求影响。
- 环境：reset VM → 干净 rcS 全端口 (80/8181/8182/49152) → auto_batch，
  profile dlink-dir816l-2.06-httpd（use_recipes, external_service, multicast_interface=br0）。
- truth_tested=6，无 no-listener，跑完 80/49152 仍存活。

## 结果

- truth_positive_functions：**ssdpcgi_main, genacgi_main, soapcgi_main**
- **overall recall 3/6 = 50%**
- **native recall 3/5 = 60%**
- harness-assisted 0/1 = 0
- missing 3：authenticationcgi_main, scandir_main, sub_40F700
- tool_only: 0
- elapsed: 6.2s

## 逐项 verdict

- ssdpcgi_main: dynamic_confirmed=2（两链 exec-confirmed，SSDP marker）
- genacgi_main: dynamic_confirmed=1（GENA callback marker）+ dynamic_no_crash=1
- soapcgi_main: dynamic_confirmed=1（MANGO_PWNED）+ dynamic_no_crash=1
- scandir_main: dynamic_no_crash=2（auth flow 成功，but en overflow child SIGSEGV runner 不自检）
- authenticationcgi_main: dynamic_unverified（无 recipe/真实 endpoint，404）
- sub_40F700: dynamic_unverified（harness-assisted，需 pthread patch）

## 失败原因分类（非漏报就都假）

- `scandir_main`: 旧基线靠 strace child SIGSEGV，当前 external persistent runner 看不到
- `authenticationcgi_main`: endpoint placeholder + 无 recipe
- `sub_40F700`: harness-assisted（pthread patch/runtime state）

## 关键修复（这条线上暴露的）

- DIR816L recipes 需同步到 VM；use_recipes
- external_service 时跳过 coverage feedback（否则杀 rcS 服务）
- use_recipes 时 auto_loop 不自造 cmd/check，recipe marker evidence 生效
- recipe marker_file 无条件 can_exec（GENA 静态 bof）
- _wait_effect 等异步 marker
- chunked WebAccess login JSON 解析
- 每次 multicast UDP send 之前 `ensure_multicast_route` (br0)，解决 route 被 daemon 删除的 race

## 证据

- docs/evidence/2026-12-27-dir816l-v11/（batch-summary/log/comparison）
- 前序 partial：dir816l-v4-partial, v6-partial, v9-partial
- truth: data/truth-dir816l.json; profile: data/service-profiles/dlink-dir816l-2.06-httpd.json

> **后续更新**：v13 经 child SIGSEGV monitor + authenticationcgi recipe + cookie fix 已到 5/6（native 5/5）；见 `docs/2026-12-27-DIR816L-AutoBatch-v13.md` / `7fbb93c`。本文保持 v11 历史记录。
