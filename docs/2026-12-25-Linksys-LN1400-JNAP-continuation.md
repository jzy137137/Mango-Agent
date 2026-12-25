# Linksys LN1400 1.0.14.216698 — JNAP 续查（2026-12-25）

此前（2026-12-23）已把 HTTP+lighttpd+jnap 跑通，但所有 action 都返回 `_ErrorUnknownAction`。
本轮继续查并得到以下结论：

- 发现 `/usr/sbin/tr069` 不存在，strace 显示 JNAP 尝试打开 `/usr/sbin/tr069/libjnap_*.so` 全部 ENOENT；
  实际库在 `/lib/libjnap_*.so`。
- 已在 VM rootfs 建 `/usr/sbin/tr069` 并链接全部 `/lib/libjnap_*.so`；再次 strace 确认这些库都成功
  open/mmap（不再缺依赖）。
- 按原厂 `etc/init.d/service_httpd.sh` 设置 `LD_LIBRARY_PATH=/usr/sbin/tr069` 后再试。
- 原厂 `www/cgi-bin/quick_setup.cgi` 的 JNAP 示例使用 `X-JNAP-ACTION: http://cisco.com/...`（代码把它改写为 linksys 前缀）；
  已试 cisco 前缀、linksys 前缀、`/JNAP/`、`/JNAP/index.cgi`、Transaction 数组格式，均仍 `_ErrorUnknownAction`。
- 也试了 `X-JNAP-Authorization: Basic ...`、`X-JNAP-Session`：都是 `_ErrorUnknownAction`，不是简单缺 auth 头。
- 已加载 setup_server.lua/libjnap_setup.so，但 HDK action registry 仍没有 action（下一步要查 UTCTX/syscfg 状态或
  HDK_LUA_LoadModulesEx 的 loadmodule 返回值）。

**当前还是未完成 HTTP 端到端复现 CVE-2026-155219**；已有证据仅到 2026-12-23 的 Lua 函数级：
`setup.stopBlinkingNodeLed(sc, {delayTimer="0; touch /tmp/..."})` 能落 marker，control 不落；不是 HTTP 复现。
证据：`docs/evidence/2026-12-25-linksys-ln1400-jnap/jnap-continuation.json`、`runs/linksys-ln1400-20261223/ln1400_jnap2.strace`。


## 续查 2：补 syscfg /var 运行态后仍 UnknownAction

- 发现 rootfs `/var` 是 symlink -> `/tmp/var`，但 `/tmp/var` 不存在（悬空），所以 `/var/run`、`/var/log`、系统共享内存都缺。
- 创建 `/tmp/var/{run,log,tmp,etc}` 后按 `/etc/system/wait` 的无 flash fallback：
  `: > /tmp/syscfg.db; chroot ... /qemu-arm-static /sbin/syscfg_create -f /tmp/syscfg.db`
  （`/sbin/syscfg_create -> syscfg`）。
- syslogd 捕获：此前 `UTOPIA: system.syscfg Shared memory file not found` / `Error initializing shared memory`；
  初始化后该错误消失。
- 新 syslog 错误：`IPA_Initialize - mkdir failed: No such file or directory`（仍阻塞）。
- 之后再次用正确 `http://cisco.com/...` header + LD_LIBRARY_PATH 请求，仍返回 `_ErrorUnknownAction`。
- 当前：HTTP+lighttpd+jnap 能通、模块 lua/libjnap 已加载，但 HDK action registry 仍不可用；下一步查 IPA_Initialize 要建的目录/UTCTX 参数。


## 续查 3：action 已注册，进展到 _ErrorUnauthorized

- 按 `libipa.so` 字符串补建 `/tmp/ipa` 和 `/tmp/var/config/ipa` 后，再请求：
  `X-JNAP-ACTION: http://cisco.com/jnap/nodes/setup/StopBlinkingNodeLed`，body `{"delayTimer":"0"}`
  → HTTP200 `{"result":"_ErrorUnauthorized","error":"Invalid authorization credentials ''"}`
  → **action 已识别**；`_ErrorUnknownAction` 消失；syslog: `Handled http://linksys.com/jnap/nodes/setup/StopBlinkingNodeLed request`。
- 也确认 `/core/GetDeviceInfo` 等 action 可以调用；`CheckAdminPassword3` 等能响应。
- 之后发现 syscfg 默认未导入：重新 `syscfg_create -f /etc/system_defaults` 后 syscfg show 有
  `http_admin_password`/`device::admin_password=admin`；hash 用 crypt 验证确实等于 admin。
- 但 Basic `admin:admin`、`admin:`、空密码仍 `_ErrorUnauthorized`；`CheckAdminPassword3(admin)`
  → `ErrorInvalidAdminPassword`，`GetAdminPasswordAuthStatus` → attemptsRemaining=0。
- 已补 `http_admin_user=admin`（syscfg get 原来空），仍未通过；可能账号锁/认证 getter 的 sysevent 状态未初始化。
- 当前状态：**JNAP action 查找已打通，停在认证**；还没有到 delayTimer 触发 os.execute 这一步。
- 下一步：查 account locked 字段/初始化 sysevent 或直接看 isvalidauth 的字段；不要错过 CVE 的无认证路径（若存在）。


## 续查 4：清掉 account locked 后 isvalidauth 仍 false

- 直接 Lua 调 `libsysctxlua`：`is_admin_account_locked()` → **true**（failed_attempts=0）。
  于是 `set_admin_account_locked(false)` + commit 后 → false；但 `isvalidauth('admin','admin')` 仍 false。
- `get_admin_password_raw()` 返回空串；`get_admin_auth_failed_limit()` 返回0（syscfg show 有 10）；说明 getter 读的
  syscfg/sysevent 实例和我们改的字段不完全一处。
- 把 `http_admin_password` 暂设明文 admin 也一样 false；随后恢复原 `$5$...` hash。
- JNAP `SetAdminPassword2/3` 未认证 → `_ErrorUnauthorized`，不能借此设密码。
- 已在 syscfg 中设 `http_admin_user=admin`、`device::admin_password=admin`；密码 hash 用 crypt 验证等于 admin。
- 当前仍停在 JNAP `_ErrorUnauthorized` / `CheckAdminPassword3` `ErrorInvalidAdminPassword`；下一步需看
  `isvalidauth` 的 C 绑定或启动 syseventd 补齐 sysevent 状态。
