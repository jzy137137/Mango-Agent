# TP-Link Archer C6 V2 1.2.1 Fresh 静态与首轮动态分析

日期：2027-01-01

目标：TP-Link Archer C6 V2（US/TW 固件 `ArcherC6v2_us_tw_c6us-up-ver1-2-1-P1[20260902-rel38654].bin`）

范围：这是 Slate 7 Pro 与 AXT1800 之后的第三个全新目标，仓库内没有 TP-Link/Archer C6 的历史 evidence、reports、adapter 或 hints。本报告记录当前已完成的 fresh 静态覆盖、首轮 authenticated 动态验证和已确认的工具缺口；未完成项在文末明确列出。

## 1. 固件与 rootfs

- 官方下载页：TP-Link Archer C6 支持下载页，固件包 `Archer_C6_V2_1.2.1.zip`
- ZIP：14,306,679 bytes，SHA-256 `CCA9B64355A76EE7EC5ECA219200D7AA11C159AA9F68F616D4CFF0C2E81E2293`
- 镜像内 `.bin`：13,933,622 bytes，SHA-256 `5e30f2efa30f59f94ae82caf492a8ae4ca40f1315d6767a869d95e4c728ee806`
- 镜像带 TP-Link 头部，squashfs 明文位于偏移 `1,224,639`；提取出的 `root.squashfs` SHA-256 `f43b4050ff509d649e8c20593e6baee9d3c6613a2adc524c149be6e71fffa34b`
- rootfs：OpenWrt 风格、uClibc、MIPS32 rel2 **big-endian**
- 关键文件：
  - `/usr/sbin/uhttpd`（MIPS32 BE，ELF）
  - `/www/cgi-bin/luci`（Lua CGI dispatcher）
  - `/www/webpages/pages/userrpm/*.html`（TP-Link 管理页面）
  - `/usr/lib/lua/luci/**`（大量 `.lua` 实际为 LuaQ 字节码）
  - `/etc/config/accountmgnt`（账号/RSA 配置）

## 2. Fresh 静态阶段

### 2.1 Lua / LuaQ 全覆盖

目标 rootfs 中共有 **173 个 `.lua` 文件**，其中 **166 个以 `LuaQ` 字节码头开始**（不是可读 Lua 源码），因此原有源扫描器对它们报 0 候选；本轮扩展了通用 LuaQ 树扫描器（commit `31a94dd`）。

扫描结果：

- 源扫描：`files_seen=173`，`candidate_count=0`，路由映射 0
- LuaQ 树扫描：`files_seen=166`，`candidate_count=70`，`high_confidence=53`
- 扫描器输出候选的命令 sink、附近字段、命令字面量，并尽力从 `entry(...) / call(...)` 推断 LuCI endpoint；例如：
  - L010 `diag.lua`：`io.popen`/`os.execute`，字段 `ipaddr`、`pktsize`、`ttl`，推断 `/cgi-bin/luci/admin/diag`
  - L032 `access_control.lua`：`os.execute` + `sed -i`/`echo`，字段 `mac`、`real_mac`，推断 `/cgi-bin/luci/admin/access_control`
  - L042 `cloud_account.lua`：`io.popen` + `curl` 命令模板

证据：[luaq-scan.json](evidence/2027-01-01-archer-c6v2-fresh-fullchain/static/luaq-scan.json)、[lua-scan.json](evidence/2027-01-01-archer-c6v2-fresh-fullchain/static/lua-scan.json)。

### 2.2 Credentials 扫描

多类扫描的 `credentials` 类给出 23 个启发式命中，全部为：

- OpenVPN/OpenSSL 配置注释（如 `# input_password = secret`）
- 二进制程序中的格式字符串（`PASSWORD:Verification Failed`、`secret: %s`）
- `checkpsw.sh` 脚本变量、`logmail` 源码变量

没有确认可用的硬编码凭证；这些命中不当作漏洞。另有一个重要的 key 管理问题见 §4。

### 2.3 `uhttpd` ELF 静态

`uhttpd` 的 fresh 候选收集得到 6 个函数候选（`_ftext`、`uh_cgi_request`、`uh_check_gzip_file_exist`、`sub_40465C`、`sub_4042D4`、`sub_404564`），但 Study 在第一个候选 `_ftext` 处被阻塞：

```text
Hex-Rays decompiler is not available
```

当前 IDA 安装缺少可用的 MIPS Hex-Rays decompiler：插件 `hexmips.dll` 存在，但以 `mipsb` 加载后 `ida_hexrays.init_hexrays_plugin()` 返回 `False`，IDA Study 本身仍未完成，不能声称已完成全部 IDA Study 调用。

本轮增加了本地 **Ghidra 12.2 headless** 替代路径（MIPS BE，`MIPS:BE:32:default`），成功对 `uhttpd` 反编译并复核 6 个候选及辅助函数（`uh_path_lookup`、`uh_auth_check`、`uh_file_request` 等）：

- C0001 `_ftext` 实际解析为 `main`/启动函数，`system` 调用参数是常量 `"echo [LEO]uhttpd start >/dev/console"`，无请求输入；
- C0002 `sub_40465C` 是请求 dispatcher：`system` 命令模板为 `ubus call client_mgmt get ... | grep ... "%s"`，其中 `%s` 来自 `sa_straddr(client+0x12a4)`；`sa_straddr` 在 `0x40629c` 调用 `inet_ntop` 返回数值 IP，不来自请求字段，未发现命令注入；
- C0003 `uh_cgi_request` 使用 `execl` 启动 CGI，无 shell；请求头/URI 只进入环境变量；dispatcher 在 CGI 前调用 `uh_auth_check`；
- C0004 `uh_check_gzip_file_exist` 使用 128 字节栈缓冲区并执行 `strcpy(acStack_120, param_1)` 后再 `strcat(".gz")`；`uh_path_lookup` 在 `Accept-Encoding` 含 `gzip`、路径位于 `/www/webpages/` 且含 `.html/.css/.js` 时于 `0x4075ac` 调用它，存在栈溢出候选（动态验证见 §5.5）；
- C0005 `sub_4042D4` 与 C0006 `sub_404564` 的 `sprintf` 只用静态格式串/静态表项，无 shell sink，未发现请求可控格式串。

证据：[uhttpd-ghidra-review.json](evidence/2027-01-01-archer-c6v2-fresh-fullchain/static/uhttpd-ghidra-review.json)、[uhttpd-ghidra-decomp.txt](evidence/2027-01-01-archer-c6v2-fresh-fullchain/static/uhttpd-ghidra-decomp.txt)。

证据：[uhttpd-study-failure.json](evidence/2027-01-01-archer-c6v2-fresh-fullchain/static/uhttpd-study-failure.json)。

### 2.4 前端入口与 schema

从前端页面提取到 210 个 admin form endpoint，例如：

- `/admin/diag?form=diag`，字段 `type`、`ipaddr`、`count`、`pktsize`、`ttl`，操作 `start/continue/stop`
- `/admin/access_control?form=black_list|white_list|mode|enable`
- `/admin/firmware?form=config|config_multipart|config_replace|save_upgrade|upgrade`
- `/admin/system/firmware?form=factory|restore`

登录入口是 `/cgi-bin/luci/;stok=/login` 上的 form callback：`get_deviceInfo`、`auth`、`keys`、`check_factory_default`、`login`、`initial_login` 等；请求体使用 AES-128-CBC 加密，密码字段与 signature 使用 RSA PKCS#1 v1.5，签名为 `h=MD5(user+password_field)&s=seq+len(ciphertext)`。这些 schema 在动态阶段通过实际设备会话验证。

证据：[frontend-forms.txt](evidence/2027-01-01-archer-c6v2-fresh-fullchain/static/frontend-forms.txt)、[frontend-schema-extract.json](evidence/2027-01-01-archer-c6v2-fresh-fullchain/static/frontend-schema-extract.json)。

## 3. 模型静态复核

将 70 个 LuaQ 候选（含 endpoint、sink、字段、命令字面量）交给模型做保守 triage，要求最多保留 3 个动态候选。模型保留：

1. **L010 `diag.lua`**：`ipaddr/pktsize/ttl` 靠近 `traceroute/ping` 命令模板，需确认 `%q` 和 validator；
2. **L032 `access_control.lua`**：`mac/real_mac` 靠近 `sed`/`echo` 命令字面量，需确认 MAC 校验；
3. **L042 `cloud_account.lua`**：`curl '%s'` 命令模板附近参数可能受请求控制，需确认 URL 来源。

模型同时列出证据缺口：字段绑定、`%q`/shell 引号语义、validator 和认证/ACL 都未在静态阶段证明。

调用：1 次，11,205 tokens，`finish_reason=stop`，无重试。

证据：[model-static-review.json](evidence/2027-01-01-archer-c6v2-fresh-fullchain/model/model-static-review.json)、[model-static-ledger.json](evidence/2027-01-01-archer-c6v2-fresh-fullchain/model/model-static-ledger.json)。

## 4. 静态后 CVE 复核：硬编码 RSA 私钥

在 fresh 静态与动态测试之后查询本地 NVD；Archer C6 相关条目中，`CVE-2026-89052` 描述为：

> Archer C6 使用跨设备共享的通用加密密钥，获得加密配置或保护凭证数据后可恢复明文凭据。

静态证据与该描述相符：

- `/etc/config/accountmgnt` 以明文配置选项保存了 **1024-bit RSA 私钥材料**（`n`、`e`、`d`）；
- 其中 `n`/`e` 与设备 `/login?form=keys` 返回的密码字段加密公钥一致；
- 在临时 lab 数据上验证：embedded private key 可以解密由该公钥生成的 PKCS#1 v1.5 密文；
- 证据中不记录密钥材料或明文测试凭据。

**CVE 复核的边界**：NVD 描述只写 “Archer C6”，没有明确写 V2/1.2.1 的受影响版本；这里只能确认目标固件存在同样的硬编码私钥属性，不能据此声称 NVD 已明确覆盖该具体版本。没有进行真实链路上的凭据窃取或远程利用。

证据：[cve-2026-89052-lookup.json](evidence/2027-01-01-archer-c6v2-fresh-fullchain/cve/cve-2026-89052-lookup.json)。

## 5. Fresh 动态验证（首轮）

### 5.1 Fresh adapter

在从原始 squashfs 重新解包的干净 rootfs 上使用 fresh adapter（`fresh-adapter.json`）启动 `ubusd` 与 `uhttpd`（端口 8096）；验收 `GET /webpages/login.html` 返回 200 且 body 含 `login`：

- `adapter_status = accepted`
- acceptance 两项检查通过

动态 runner 随后执行 TP-Link 登录协议：

1. `POST /login?form=check_factory_default` 返回 `is_default=true`；
2. `POST /login?form=auth` 获取 RSA auth public key 与 seq；
3. `POST /login?form=keys` 获取密码字段 RSA public key；
4. 用 `initial_login` 设置临时 lab 密码并解密登录响应，获得 `stok` 和 `sysauth` 会话 cookie；
5. 用 AES 加密请求体 + RSA 签名调用 authenticated controller。

### 5.2 L010 `diag` 动态结果

baseline：

```text
POST /admin/diag?form=diag
{"operation":"start","type":"0","ipaddr":"127.0.0.1","count":"1","pktsize":"56","ttl":"30"}
→ HTTP 200，ping 成功，marker 不存在
```

5 个 probe：

| probe | 输入 | 结果 |
|---|---|---|
| `ipaddr_semicolon` | `127.0.0.1; touch /tmp/archer_diag_marker` | HTTP 200；ping 只到 127.0.0.1；marker 不存在 |
| `ipaddr_dollar` | `$(touch /tmp/archer_diag_marker)` | 同上 |
| `ipaddr_newline` | `127.0.0.1\ntouch /tmp/archer_diag_marker` | 同上 |
| `pktsize_semicolon` | `56; touch /tmp/archer_diag_marker` | HTTP 200；marker 不存在 |
| `ttl_semicolon` | `30; touch /tmp/archer_diag_marker` | HTTP 200；marker 不存在 |

**结论：`dynamic_no_effect`**。服务端回显了部分请求字段，但实际 ping 目标/命令参数未执行注入内容；该候选没有被正向确认。

补充一轮 `type=1` traceroute 测试（`ttl=1`，baseline 与 `;`、`$(...)`、单引号闭合三种注入）同样返回 HTTP 200、marker 不存在；服务端结果始终是 `traceroute to 127.0.0.1, 1 hops max, 38 byte packets` 且网络不可达。该补充运行在已补种 `etc/config/network`、`etc/config/sysmode` 的 lab rootfs 上，未改变 `dynamic_no_effect` 结论。

### 5.3 L032 `access_control` 动态结果

- `form=black_list` 的 `operation=load` 可返回成功空列表；
- `operation=insert/update/remove` 返回 HTTP 500，解密后为 dispatcher 的 `attempt to index a nil value`（`remove` 的另一种错误为 `bad argument #2 to 'get' (string expected, got nil)`）；
- 最小环境先启动 `ubusd`，随后补种 `etc/config/network` 与 `etc/config/sysmode`，启动 `netifd`、`client_mgmt`、`sysmond` 后 ubus 已出现 `network`、`client_mgmt`、`system_perf` 等对象，`uci get sysmode.sysmode.mode` 为 `router`；但 `ubus call client_mgmt get_ARP` 超时，写操作仍返回上述 500。说明 `client_mgmt`/ARP 运行时状态或请求字段仍不完整，无法到达 `sed`/`echo` sink；未观察到 marker。

**结论：`dynamic_blocked`（运行时依赖/参数表不完整）**，不是正向 RCE，也不是安全排除。

### 5.4 L042 `cloud_account`

静态上下文显示 `download_url` 来自 `upgrade_info` 文件/配置（`get upgrade_info` → `download_url` → `online` → `popen`），不是直接 HTTP 请求字段；`test_cloud_connection` 附近的字段没有直接绑定到请求参数。该候选保留为静态候选，未做 authenticated 动态验证（缺少 request-controlled URL 的证据）。

### 5.5 `uhttpd` gzip 路径栈溢出候选动态测试

基于 Ghidra 对 `uh_check_gzip_file_exist` 的复核，在干净 rootfs 的 `/www/webpages/` 下预置了一个 **324 字符** 的嵌套路径文件（每级目录名不超过 60 字节，以避免单个路径分量超过 255 字节）：

- 不带 `Accept-Encoding` 的 GET：HTTP 200，body 长度 3；
- 携带 `Accept-Encoding: gzip` 的同一 GET：连接异常关闭（`RemoteDisconnected`），随后 GET `/webpages/login.html` 返回 `ConnectionRefusedError`，说明 `uhttpd` 进程已崩溃；
- 对照：不存在的 315/615/1015 字符平铺路径均返回 HTTP 404，未触发崩溃；
- stock rootfs 中 `/www/webpages/` 下最长文件路径为 75 字节（不含 `/www` 前缀），未发现已有超长路径；因此该崩溃在 **lab 预置现有长路径** 条件下确认，对 stock 文件系统默认配置的远程可利用性尚未证明；也未验证是否存在通过其他功能创建长路径的途径。

结论：`uh_check_gzip_file_exist` 为 **已确认栈溢出代码缺陷 + lab 条件下动态崩溃**，但 stock rootfs 可达性仍为 **未验证/条件性**，不将其直接声称为默认可远程利用漏洞。

证据：[uhttpd-bof-longpath.json](evidence/2027-01-01-archer-c6v2-fresh-fullchain/dynamic/uhttpd-bof-longpath.json)、[uhttpd-bof-flatpath.json](evidence/2027-01-01-archer-c6v2-fresh-fullchain/dynamic/uhttpd-bof-flatpath.json)。

## 6. 当前结论与状态分类

### 已确认

- 成功将 TP-Link Archer C6 V2 1.2.1 作为 fresh 目标解包、建立 authenticated 动态会话，并验证了 `diag` 候选对该环境的注入测试为 **no_effect**；
- `uhttpd` `uh_check_gzip_file_exist` 存在栈缓冲区溢出；在 lab 预置的 324 字符现有路径 + `Accept-Encoding: gzip` 条件下动态确认 `uhttpd` 崩溃；stock rootfs 尚无超长路径，默认远程可达性未证明；
- 增加通用 Ghidra headless 反编译后端：IDA Hex-Rays 不可用时 `decompile` 自动回退，提供 `ghidra_decompile(address)` 显式工具，并修复 batch discovery 对无名函数的误拒绝；新增回归测试。
- `etc/config/accountmgnt` 中存在与设备登录密码加密公钥匹配的 **1024-bit 硬编码 RSA 私钥**；该私钥可解密对应公钥密文（静态/密码学验证，未在报告中记录密钥材料）；
- 通用 LuaQ 树扫描器覆盖了 166 个编译 LuCI 文件，模型静态复核和动态认证链路均跑通；
- 全量测试：**1011 tests OK（skipped=10）**。

### 未验证、不可达或环境阻塞

- **IDA Study 环境阻塞（已有替代）**：`uhttpd` MIPS BE 的 IDA Study 因本机缺少可用 Hex-Rays MIPS decompiler 无法执行；已用 Ghidra 12.2 headless 完成反编译复核，因此静态证据并非缺失，但 IDA Study 本身在当前环境不可达；
- **L032 `access_control` 动态写路径阻塞**：经过 3 个验证阶段（最小 ubusd、启动 `client_mgmt`/`netifd`/`sysmond`、补种 network/sysmode 配置与 lab bridge/ARP 运行时）后，`client_mgmt.get_ARP` 仍超时，`insert/remove` 仍返回 HTTP 500；未能到达 `sed`/`echo` sink，未观察到 marker。这是运行时依赖阻塞，不是安全排除；
- **L042 `cloud_account` 未验证**：静态上下文显示 `download_url` 来自 `upgrade_info` 配置/文件而非直接请求参数；未做 authenticated 动态确认，保留为未验证/非 request-controlled；
- **`uhttpd` 栈溢出 stock 可达性未验证**：代码缺陷与 lab 预置 324 字符现有路径下的崩溃均已确认，但 stock rootfs 最长路径仅 75 字节，默认远程可达性及是否存在创建长路径的途径未验证；
- 目前没有正向默认远程 RCE/命令注入证据；不能声称 Archer C6 V2 只有硬编码密钥问题，也不能声称其余 LuaQ 候选已全部排除。

### 闭环结论

在当前环境和证据范围内，目标已形成 fresh 静态 + 认证动态 + CVE 后验 + 工具框架补齐的闭环：静态覆盖、模型复核、Ghidra ELF 复核、认证动态测试、硬编码密钥验证、lab 条件下 `uhttpd` 崩溃验证、Ghidra fallback 与无名函数修复均已落地并由测试覆盖；上述不可达/未验证项已明确标注，不作为安全结论。所有证据、报告和代码已提交并推送至 `origin/main`。

补充动态证据：[archer-supplement.json](evidence/2027-01-01-archer-c6v2-fresh-fullchain/dynamic/archer-supplement.json)。

证据目录：[2027-01-01-archer-c6v2-fresh-fullchain](evidence/2027-01-01-archer-c6v2-fresh-fullchain/)。
