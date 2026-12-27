# DIR-816L v4：clean rcS 后首个部分对照

日期：2026-12-27（长期目标 Round 4）。

## 环境

reset VM → 干净 rcS 多端口启动（80/8182/49152 listener 齐全）→ DIR816L auto_batch，
use_recipes + external_service，skip coverage。reset 清 /tmp，/tmp boot scripts、
report tar 重新 scp。

## v4 结果（部分有效）

- 6 records: positive 1, no_positive 5
- truth_tested 6, truth_positive_functions = ["soapcgi_main"]
- **partial recall_on_tested_truth = 1/6 = 0.1667**（5 native 中 1/5 = 20%）
- positive 证据：
  - `soapcgi_main` chain4 recipe `dir816l-206-soap-service-cmd`
  - `exec-confirmed` marker `MANGO_PWNED` at `/var/htdocs/upnp/LAN-1/mango_pwned`
- missing (v4): authenticationcgi_main, genacgi_main, scandir_main, ssdpcgi_main, sub_40F700

## 但 v4 不是最终 recall

- v4 后半 rcS 服务退化，ssdp 等得到 no-listener；所以 1/6 是 partial，不是完整
  可比的最终召回
- GENA callback: recipe 已 200，v4 结束后 `/gena_pwn` marker 已出现（异步）
  → dynamic_runner 检查太早；已加 `_wait_effect(path, 3s)` 轮询 marker（下轮复跑）
- scandir: WebAccess auth flow 响应 JSON 解析 `Extra data` → env-broken，需再查
- authenticationcgi_main: 用 placeholder endpoint / 无 recipe → 404，不变
- sub_40F700: 仍无 recipe 且 harness 需要 pthread patch/state

## 提交 / 证据

- 证据：docs/evidence/2026-12-27-dir816l-v4-partial/
- 代码：dynamic_runner `_wait_effect`（异步 marker 等待，3s）
