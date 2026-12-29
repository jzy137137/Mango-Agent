# AC20 登录跳转调查 · 运行时与反汇编证据（Round 25；Round 26 更正）

日期：2026-12-28。

> **Round 26 更正（2026-12-29）**：本文件记录的 302 登录跳转不是 R7
> 认证阻塞，而是 `form_fast_setting_wifi_set` 在 `ssid` 为空时自己调用的
> `websRedirect("login.html")`。`g_User`/`g_Pass` 为空时 R7 反而放行。
> Round 26 补上 `ssid` 与 `timeZone=-x:<长串>` 后，AC20 v24 达到 11/11。
> cfmd 的 MTD 阻塞是真实存在的独立问题，但不是该 truth 的阻塞原因。

本文件归档 `form_fast_setting_wifi_set` 在 Round 25 的登录跳转调查过程。
原始的 HTTP/内存观察仍然有效，关于“该跳转来自认证层”的推断已被 Round 26
推翻；本文件保留原始证据并在下方标注更正。

## 目标与运行环境

- 目标：Tenda AC20 `httpd`
- SHA-256：`6887f4676af57e8eb74d289d4e1e3d256a615d3ff03bd6bc25b8fa765eb98af7`
- 架构：MIPS32 little-endian
- 动态运行：rootfs 内 `chroot + qemu-mipsel-static /bin/httpd`
- accepted adapter 只启动 `/bin/httpd`，没有启动 `cfmd` 或其它配置服务。

## HTTP 观察

| 请求 | 观察 |
|---|---|
| `POST /login/Auth`，错误密码 | 302 → `http://192.168.0.1/main.html`；设置 `password=<随机值>` cookie；`getLoginInfo` 的 `leftTimes` 仍为 5 |
| `POST /login/Auth`，`admin` + `md5("admin")` | 同上 |
| `POST /login/Auth`，`admin` + `md5("")` | 同上 |
| `POST /login/Auth`，空 `username` / 空 `password` | 同上 |
| 携带上述 cookie、Basic `admin/admin` 或 AJAX header 请求 `POST /goform/fast_setting_wifi_set` | 302 → `http://192.168.0.1/login.html` |

多次 `/login/Auth` 的行为一致，`leftTimes` 不变化，因此不能把该响应解释为
“已用某个默认密码登录成功”，也不能据此证明匿名/默认凭据可用。

## 运行时内存

通过运行中 qemu-user 进程的 `/proc/<pid>/mem` 读取（guest VA 加固定 bias）：

| 符号 | guest 地址 | 运行时值 |
|---|---|---|
| `g_User` | `0x4ffa7c` | 全 0 |
| `g_Pass` | `0x4ffabc` | 全 0 |
| `g_loginErrorInfo` | `0x4fefe0` | 全 0 |
| `loginUserInfo[0]` | `0x4ff9dc` | `192.168.0.1`，time=6615 |

`g_User` / `g_Pass` 为空，而 `loginUserInfo` 中出现了客户端 IP，说明一次带有
空字段的请求曾走到会话记录路径；但这并没有让后续受保护请求通过。

## 二进制证据

- `/login/Auth` 分支位于 `R7WebsSecurityHandler`（`0x435150`）内，约
  `0x4363ac` 之后：通过 `websGetVar` 读取 `password` 与 `username`，分别与
  GOT 中的 `g_User`（`0x4f23a0` → `0x4ffa7c`）和 `g_Pass`
  （`0x4f2328` → `0x4ffabc`）做 `strcmp`。
- `main`（`0x433464`）在启动时调用 `getwebuserpwd(1)`（`0x434088`）和
  `getwebuserpwd(0)`；前者读取 `sys.username` / `sys.userpass`，对应
  `g_User` / `g_Pass`。
- `getwebuserpwd` 依赖 `GetValue`（`libcommon.so` 的 `0x1b318`）；该函数
  只是把请求转发给 cfms 配置服务，类型参数为 4。
- `cfmd` 在临时 rootfs 中启动失败，日志为：

  ```text
  func:cfms_apmib_default, line:365, get mtd size is fail.
  ```

  `cfmd` 依赖 `/dev/mtd*`、`/cfg/mib.cfg` 与 `/webroot/default.cfg`，缺少
  MTD 时无法初始化 MIB，也未能建立 `/var/cfm_socket`。
- `R7WebsSecurityHandler` 在 `0x435a84`–`0x435a98` 还有 `g_User[0] == 0`
  的提前分支。Round 26 证明该分支在无管理员密码配置时放行请求；
  `form_fast_setting_wifi_set` 的 302 来自它自己的 `ssid` 空值守卫
  （`0x4422bc` 调用 `websRedirect("login.html")`）。

## 结论与边界

当前 adapter 只启动 `httpd`，而 AC20 的 `g_User` / `g_Pass` 依赖 `cfmd`
配置服务初始化；`cfmd` 在无 MTD 的测试 rootfs 中启动失败。这会使
`g_User`/`g_Pass` 为空，但 R7 的 `g_User` 空分支因此放行请求。
`form_fast_setting_wifi_set` 当时持续得到登录页重定向的原因已被 Round 26
确认：`ssid` 为空触发 handler 自身跳转，与认证层无关。

本轮没有修改进程内存、没有注入凭据、没有按固件名硬编码认证路径。该
handler 的 truth 在 Round 25 时仍未被证实；v23 把它保守记为
`auth-required` / `dynamic_unverified`，而不是 `dynamic_no_crash`。
Round 26 已通过补 `ssid` 与 `timeZone` 守卫形状在 v24 中动态确认该 truth。
