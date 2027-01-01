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

当前 IDA 安装缺少可用的 MIPS Hex-Rays decompiler：插件 `hexmips.dll` 存在，但以 `mipsb` 加载后 `ida_hexrays.init_hexrays_plugin()` 返回 `False`，无法完成 MIPS BE `uhttpd` 的 decompile Study。此 ELF 的完整 Study 尚未完成，不能声称已完成全量 ELF 动态队列。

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

## 6. 当前结论与下一步

### 已确认

- 成功将 TP-Link Archer C6 V2 1.2.1 作为 fresh 目标解包、建立 authenticated 动态会话，并验证了 `diag` 候选对该环境的注入测试为 **no_effect**；
- `etc/config/accountmgnt` 中存在与设备登录密码加密公钥匹配的 **1024-bit 硬编码 RSA 私钥**；该私钥可解密对应公钥密文（静态/密码学验证，未在报告中记录密钥材料）；
- 通用 LuaQ 树扫描器覆盖了 166 个编译 LuCI 文件，模型静态复核和动态认证链路均跑通；
- 全量测试：**1011 tests OK（skipped=10）**。

### 尚未完成

- `uhttpd` MIPS BE ELF 的 Study 被本机缺少 Hex-Rays MIPS decompiler 阻塞（已收集 6 个候选，尚未 Study）；
- L032 `access_control` 的 authenticated write 路径仍受 `client_mgmt`/ARP 运行时状态或请求字段不完整阻塞；即使补种 network/sysmode 配置并启动 `netifd`/`client_mgmt`/`sysmond`，`client_mgmt.get_ARP` 仍超时、insert/remove 仍 HTTP 500；
- L042 `cloud_account` 未动态测试；
- 目前没有正向 RCE/命令注入证据；不能声称 Archer C6 V2 只有硬编码密钥问题，也不能声称其余 LuaQ 候选已排除；
- 目标尚未达到与 Slate/AXT1800 同等级的“静态 + 动态闭环完成”口径，后续需要补齐 MIPS decompiler 或替代静态工具、补齐运行时 ubus 对象，并继续验证高优先级候选。

补充动态证据：[archer-supplement.json](evidence/2027-01-01-archer-c6v2-fresh-fullchain/dynamic/archer-supplement.json)。

证据目录：[2027-01-01-archer-c6v2-fresh-fullchain](evidence/2027-01-01-archer-c6v2-fresh-fullchain/)。
