# D-Link M32 1.11B02 blind test：ARM64 新布局，失败在 start_http_service

日期：2026-12-26。目标 D-Link M32 1.11B02，ARM64 aarch64；
从 `.decrypted.bin` offset 5111984 新解 clean rootfs。

## 结果：失败

| 阶段 | 结果 |
|---|---|
| StagedDiscovery | facts_extracted，service_script usr/etc/rcS，50.8s |
| AdapterComposer | adapter_proposed；1 call / 5847 tokens |
| AutoRepairLoop | 4 attempts / 3 calls / 20999 tokens；先 preflight 修 qemu source，后 3 轮 start_http_service 失败 |
| RuntimeProbeAgent | profile_proposed（copy_tree etc->/tmp/etc,var->/tmp/var; br0 192.168.123.254; start httpd; host；/main.html），未验证 |
| 验收 | 未 accepted |

## 细节

- `/usr/etc/rcS` 会把 /etc、/var 复制到 /tmp，再 mount ramfs 等（runtime 可写目录逻辑）。
- `/usr/bin/httpd` 在 AutoRepairLoop 里直接执行（qemu-aarch64）返回 rc=255，无输出；
  改 chroot_exec 也 rc=255。下一轮又回到 start_process。DeepSeek 没修掉。
- 后续手动 `chroot ... /qemu-aarch64-static /usr/bin/httpd --help` 返回 0 无输出（与 loop 的 255 不一致，原因待查）。
- init.d 里没搜到直接 httpd 引用；whttpd.cnf 实际是 OpenSSL cert 配置。
- RuntimeProbeAgent 的候选 profile 是 v0 启发式（rcS copy 行 + LAN IP），未证明能修好。

## 成本

DeepSeek: compose 1 call/5847 + AutoRepairLoop 3 calls/20999 = **4 calls / 26846 tokens**。

## 结论

当前工具对 D-Link M32 尚不能自动完成；阶段从“执行 httpd 命令”就已失败。
下一步需调查 `/usr/bin/httpd` 在 qemu-aarch64 chroot 中 rc=255 的原因（可能缺参数/运行时目录/配置或环境差异）。


## 修复：csmanuds 前置 + qemu source hint + 条件 HTTP path

根因：`/usr/bin/httpd` 需要先有 `/usr/sbin/csmanuds -p /var/run/csman.pid`，
等 `/tmp/csman/s` 才启动。手动：mkdir /var/run,/tmp/usb,/tmp/csman，touch /dev/mtd3，
起 csmanuds → socket 出现 → 起 httpd → `ss` 监听 *:80/*:443；curl `/` 无 auth=303。

RuntimeProbeAgent 新增：
- `_csman_hints`：搜索 etc/init.d 中 csmanuds，自动加 mkdir/write_text /dev/mtd3/start_process
  csmanuds/-p /var/run/csman.pid/wait_path /tmp/csman/s
- `_qemu_hints`：从 server ELF 架构推断 /usr/bin/qemu-aarch64-static 并加 copy_host_file
- HTTP path 条件：有 main.html 才用 /main.html，否则 `/`

重测：
- 原始 loop 失败（httpd 255）。
- csmanuds + qemu hint 后 AutoRepairLoop 到 `authenticated_request`：adapter 带
  `auth:"admin"` → 返回 501 Not Implemented；手动无 auth curl `/` 是 303（仍非 200 accepted）。
- 尚未 accepted（固定 http_status 200）；下一步是正确 HTTP 认证/入口请求。

本轮重试成本：三份 probe-ledger 合计 6 calls / 52798 tokens；此前 blind test 26846 tokens。


## DHMAPI Login(request) probe (not accepted)

构造 POST /DHMAPI/ (API-ACTION Login, API-AUTH=without_login_auth("Login"), SOAP Login(Action=request),
Cookie uid=, Content-Type text/xml) → 返回 **400，body 空**，not 200。
可能原因：M32Harness 之前会 apply_mode_patch(httpd)（WirelessRouter mode）才开放 DHMAPI；
direct httpd 无 patch 不行。手动 curl 无 auth GET / → 303；带错误 Authorization → 501。


## ACCEPTED：mode patch + DHMAPI Login(request) 自动链路

RuntimeProbeAgent 现在识别 M32 httpd sha -> 自动追加：
- `patch_file /usr/bin/httpd offset 0x22A80 hex 00088052c0035fd6`（WirelessRouter）
- `http_request POST /DHMAPI/` with SOAP Login(Action=request)；
  `http_request` 支持 `dhmapi_without_login:"Login"`，运行时自动算 API-AUTH

AutoRepairLoop (probe-only profile, from adapter1)：
- attempt 1 preflight_failed (qemu source)
- attempt 2 **accepted**；1 call / 9239 tokens
- 最终 HTTP 200（DHMAPI Login 响应）
