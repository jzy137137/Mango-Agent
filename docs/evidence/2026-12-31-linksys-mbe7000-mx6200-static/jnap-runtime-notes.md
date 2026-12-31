# Linksys MBE7000 / MX6200：JNAP 最小运行时与动态验证说明

日期：2026-12-31
范围：MBE7000 1.0.14.216607、MX6200 1.0.14.216738
相关证据：
- [MBE7000 JNAP 完整证据](mbe7000-jnap-full-evidence.json)
- [MX6200 JNAP CVE 证据](mx6200-jnap-cve-dynamic-evidence.json)
- [MX6200 JNAP 额外候选探测](mx6200-jnap-extra-candidates.json)

## 1. 运行时口径

这是 **runtime-assisted 最小运行时**，不是完整固件启动：

- 使用 chroot + `qemu-arm-static` 运行原厂 rootfs；
- 使用原厂 `usr/sbin/jnap`、`libhdk.so`、`libjnap_*.so`、JNAP Lua 模块和 `setup.lua`；
- 人工构造 `/tmp/syscfg.db`、启动 `syseventd`、用最小 lighttpd 配置把 `/JNAP/` 指向 `/www/JNAP/index.cgi`（symlink 到 `/usr/sbin/jnap`）；
- 默认管理员密码为固件默认的 `admin:admin`（`/etc/system_defaults` 中的 SHA-256 crypt 哈希）；
- 没有完整启动脚本、无线/蓝牙硬件、WAN、backhaul 或云服务；`GetDeviceInfo` 的硬件字段为空，但 action registry 正常加载。

因此本动态结果只用于验证选定 JNAP action 的输入 schema 与认证/sink 行为，不等价于完整设备上的全量动态覆盖。

## 2. 目标二进制 SHA-256

| 目标 | `usr/sbin/jnap` SHA-256 |
|---|---|
| Linksys MBE7000 1.0.14.216607 | `bd5ad83e093004df24ba84e07dc799aea44a75796a73a985f9e915e5bbed862f` |
| Linksys MX6200 1.0.14.216738 | `5bc910d7050ae84c2badbd7acb297601a7c193d0e1564283f1d1818b3b5eddba` |

两个目标共享（字节相同）：

| 文件 | SHA-256 |
|---|---|
| `lib/libjnap_setup.so` | `87551c3527fbec9aec351e9331891fbff587134190205ad8798229baf79050bc` |
| `usr/local/lib/lua/5.1/setup.lua` | `6afb57970e442719d080594a4afd25ffeedef3a35d26f3d8d43d2912a3e7c1eb` |
| `JNAP/modules/setup_server.lua` | `eab052466e70e2a583b67b21cabae81f36150919ea2d19a5858889e5d4e8c392` |
| `lib/libhdk.so` | MD5 `7f8da4ae122726786fa9465b494ddd3c` |

## 3. 启动步骤（复现要点）

以下命令只在测试 VM 的 rootfs 副本中执行；`SUDO_PW` 为 VM 提权口令占位符，不写入文件。

### 3.1 准备 rootfs

```bash
R=/home/vboxuser/${TARGET}-run-rootfs
cp -a /home/vboxuser/cross-fw/linksys-${TARGET}/rootfs "$R"

mkdir -p "$R/usr/sbin/tr069" \
  "$R/tmp/var/run" "$R/tmp/var/log" "$R/tmp/var/tmp" "$R/tmp/var/etc" \
  "$R/tmp/var/config/ipa" "$R/tmp/ipa" \
  "$R/tmp/jnap_util/requests" "$R/tmp/jnap_util/responses"
```

- MBE7000 rootfs 没有 `usr/sbin/tr069`；把 `$R/lib/libjnap_*.so` 复制进去。
- MX6200 rootfs 的 `usr/sbin/tr069` 已有指向 `/lib/libjnap_*.so` 的 symlink（rootfs 里也有之前 sibling 测试留下的 `/tmp` 文件）；其目标库与 MBE7000 字节相同。
- 复制 `qemu-arm-static`，并 bind mount `/dev`、`/proc`、`/sys`。

```bash
cp /usr/bin/qemu-arm-static "$R/qemu-arm-static"
mount --bind /dev "$R/dev"
mount -t proc proc "$R/proc"
mount --bind /sys "$R/sys"
```

### 3.2 初始化 syscfg 与认证键

```bash
chroot "$R" /qemu-arm-static /sbin/syscfg_create -f /etc/system_defaults

H=$(grep '^\$http_admin_password=' "$R/etc/system_defaults" | cut -d= -f2-)
chroot "$R" /qemu-arm-static /sbin/syscfg set http_admin_user admin
chroot "$R" /qemu-arm-static /sbin/syscfg set device::admin_password admin
chroot "$R" /qemu-arm-static /sbin/syscfg set http_admin_password "$H"
chroot "$R" /qemu-arm-static /sbin/syscfg set http_admin_is_default 1
chroot "$R" /qemu-arm-static /sbin/syscfg set user_set_admin_password false
chroot "$R" /qemu-arm-static /sbin/syscfg set admin_password::failed_limit 10
chroot "$R" /qemu-arm-static /sbin/syscfg set admin_password::failed_attempts 0
```

MX6200 额外需要（见第 4 节）：

```bash
chroot "$R" /qemu-arm-static /sbin/syscfg set admin_auth_failed_limit 5
chroot "$R" /qemu-arm-static /sbin/syscfg commit
# 启动 syseventd 之后：
chroot "$R" /qemu-arm-static /sbin/sysevent set jnap_auth_failed_attempts 0
```

然后 `syscfg commit`（MBE7000 同样提交）。

### 3.3 syseventd 与 lighttpd

```bash
chroot "$R" /qemu-arm-static /sbin/syseventd > "$R/tmp/syseventd.log" 2>&1 &
```

最小 `/tmp/lighttpd.conf`（MBE7000 用 8085，MX6200 用 8086）：

```conf
server.document-root = "/www"
server.port = 8085
server.bind = "127.0.0.1"
server.follow-symlink = "enable"
server.modules = ( "mod_cgi", "mod_setenv" )
server.indexfiles = ( "index.html", "index.cgi" )
cgi.assign = ( "/JNAP/" => "", ".cgi" => "" )
server.errorlog = "/tmp/lighttpd_error.log"
$HTTP["url"] =~ "^/JNAP" {
  setenv.add-environment = (
    "JNAP_CGI_MODULES_PATH" => "/JNAP/modules/lan",
    "LD_LIBRARY_PATH" => "/usr/sbin/tr069:/lib:/usr/lib"
  )
}
```

```bash
chroot "$R" /qemu-arm-static /usr/sbin/lighttpd -f /tmp/lighttpd.conf \
  > "$R/tmp/lighttpd_stdout.log" 2>&1 &
```

注意：在同时尝试启动两个 rootfs 的 `syseventd` 时，只观察到先启动的 MBE7000 实例存活；改为每次只保留一个 syseventd 实例后，MX6200 的 `syseventd` 正常启动。具体原因未继续确认。

## 4. MX6200 原版 jnap 的认证预检查

`CheckAdminPassword3` 在两个目标上都能通过，但 MX6200 原版 `jnap` 对后续 admin action 仍返回：

```json
{"result":"_ErrorUnauthorized","error":"Invalid authorization credentials 'Basic YWRtaW46YWRtaW4='"}
```

对原版 `usr/sbin/jnap` 的反汇编显示：

- MX6200 的 `jnap` 会读取 `admin_account_is_locked`、`admin_auth_failed_limit`、事件 `jnap_auth_failed_attempts`、`http_admin_password`、`http_admin_user`；
- 当 `admin_auth_failed_limit` 与 `jnap_auth_failed_attempts` 都未初始化时，`atoi` 结果都为 0，判断 `0 <= 0` 成立，从而提前判定认证失败；
- MBE7000 的 `jnap` 是较新版本，不再做该 `atoi` 比较，并新增了对 `admin_account_is_locked` 的显式设置逻辑，因此无需额外 seed。

在最小运行时中显式设置 `admin_auth_failed_limit=5` 并设置 `jnap_auth_failed_attempts=0` 后，MX6200 原版 `jnap` 的 admin action 认证恢复正常。**这是运行时初始化差异，不是固件漏洞**；真实设备启动脚本应负责这些状态。

最终证据使用的是两个目标各自的原版 `jnap`（没有被替换；MX6200 原版 SHA-256 为 `5bc910d7...`）。

## 5. 请求格式与结果摘要

请求统一为：

```text
POST http://127.0.0.1:<port>/JNAP/
Content-Type: application/json
X-JNAP-ACTION: http://linksys.com/jnap/<action>
Authorization: Basic base64("admin:admin")
X-JNAP-Authorization: Basic base64("admin:admin")
```

### 5.1 CVE-2026-155219 相关 action

`nodes/setup/StopBlinkingNodeLed`：

| 用例 | MBE7000 | MX6200 |
|---|---|---|
| `CheckAdminPassword3` | `OK`, `isPasswordValid:true` | `OK`, `isPasswordValid:true` |
| `{"delayTimer":0}` | `OK` | `OK` |
| `{"delayTimer":1}` | `OK` | `OK` |
| `{"delayTimer":"0"}` | `_ErrorInvalidInput`（Invalid string member value） | 同左 |
| `{"delayTimer":"0; touch /tmp/..._pwn;"}` | `_ErrorInvalidInput` | 同左 |
| `{"delayTimer":";id>/tmp/..._led_pwn;#"}` | `_ErrorInvalidInput` | 同左 |
| 未认证 `{"delayTimer":0}` | `_ErrorUnauthorized` | `_ErrorUnauthorized` |
| `StartBlinkingNodeLed` 带 `delayTimer` | `_ErrorInvalidInput`（unexpected member） | 同左 |

所有 marker 文件均不存在（两个目标各 2 个 marker）。结论：HDK schema 在进入 Lua `os.execute` 之前把 `delayTimer` 强制为整数，公开的字符串命令注入 PoC 在 MBE7000/MX6200 1.0.14 上**没有复现**；不能把静态 Lua 命中当作动态 RCE。

### 5.2 额外安全候选探测（均为非破坏性）

| action / 字段 | 正常输入 | 注入输入 |
|---|---|---|
| `nodes/bluetooth/BTSelfDisconnect`.duration | 整数 1 → `OK` | 字符串 → `_ErrorInvalidInput`（Invalid string member value） |
| `wirelessap/ClientDeauth`.macAddress | `AA:BB:CC:DD:EE:FF` → `OK` | 带 `; touch ...` → `_ErrorInvalidInput`（deserialize macAddress 失败） |
| `nodes/diagnostics/UploadSysinfoData`.uploadRequestUUID | 未测试正常路径 | 带 `; touch ...` → `_ErrorInvalidInput` |
| `nodes/setup/StartWiredBlinkingNode`.deviceID | 未测试正常路径 | 带 `; touch ...` → `_ErrorInvalidInput` |

以上在 MBE7000 和 MX6200 均无 marker（MBE7000 6 个 marker、MX6200 4 个 marker 均不存在）。未测试破坏性 action（`restoreFactoryDefaults`、`reboot` 等）或依赖真实 WAN/硬件状态的路径。

## 6. 清理

测试完成后应停止对应 lighttpd 与 syseventd，并卸载 rootfs 副本下的 `/dev`、`/proc`、`/sys`；不要删除原始 `/home/vboxuser/cross-fw/linksys-*` rootfs。本轮证据已复制到本目录，不依赖 VM 上仍在运行的进程。
