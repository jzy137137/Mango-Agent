# TP-Link TL-WR841N V14 4.19 Build 261225 — Fresh 全链路分析

日期：2027-01-01。目标：美国版 **TL-WR841N V14**，固件 **0.9.1 4.19 Build 261225**
（镜像文件名 `TL-WR841Nv14_US_0.9.1_4.19_up_boot[261229-rel10890]_2026-12-28_11.02.31.bin`）。

本轮完成：新鲜镜像获取与解包、`httpd` 危险接收器扫描、模型候选复核、`libcmm` / `ated_tp` / `tddp` 关键路径静态复核、本地 NVD 后验、`firmware_extract` 的 TP-Link 头 + SquashFS 支持与单测，以及在 VM 中复现 **`ated_tp` TCP/5000 命令注入**。HTTP 服务自身因 qemu-user 的 SysV 共享内存与 `cos` 初始化问题未能启动，因此 HTTP 层候选只做了静态复核，未做动态验证。

## 1. 目标与镜像

- 官方下载页：<https://www.tp-link.com/us/support/download/tl-wr841n/v14/>
- 下载包：`firmware/tl-wr841n-v14-4.19-261225/firmware.zip`
  - size 4,763,025；SHA-256 `6bd5cb653063466ef6e7e5868e73e7f22bfeff2c473aabb3dded8a2e776f3b91`
- 镜像：4,063,744 bytes；SHA-256 `263dada66499f6d7797b1a7a50526c1331c4214b170a489f35f2bbbafb0abb65`
- 容器结构（binwalk + `unsquashfs` 实测）：
  - TP-Link 厂商头 `ver. 2.0`
  - U-Boot 1.1.3 版本串在 `0xD510`
  - LZMA kernel 在 `0x10400`，解压后 2,986,732 bytes
  - **SquashFS 4.0 little-endian，xz** 在 `0x100200`（1,049,088），大小 2,998,448 bytes，553 inodes
  - 架构：**MIPS32 little-endian**
- rootfs：`firmware/tl-wr841n-v14-4.19-261225/rootfs`（361 个常规文件；VM `unsquashfs` 共创建 361 files / 42 dirs / 60 symlinks / 90 devices）
- 关键二进制（完整哈希见 [firmware.json](evidence/2027-01-01-tl-wr841n-v14-fresh-fullchain/firmware.json)）：
  - `usr/bin/httpd`：127,628 bytes，SHA-256 `1aef5f489b13875d946e6919c928a955b472ff4b1339bf4d5bb417e5c81e69cf`
  - `lib/libcmm.so`：918,980 bytes，SHA-256 `0fabde48f88bc04be93c35537e6a85ffb732f10f14efc1e37e3bb41c0186b06e`
  - `usr/bin/ated_tp`：15,688 bytes，SHA-256 `9706a289aa598300f06fe68d126a2cb7ee2ca5010c1bafd56cc65c43c39a49ed`
  - `usr/bin/tddp`：49,112 bytes，SHA-256 `6e968ce73d635f51d141993e0e771f833d3e69883bf0f5e3f8bf032c4310dc28`

**Fresh 边界**：本目标未复用历史目标的 adapter、hint、报告或目标专用代码；结构、哈希、端点与候选均来自本次下载镜像与本次反编译/扫描。`httpd` 与 `libcmm` 的符号表由镜像自带；`ated_tp` 为 stripped 二进制，使用 Ghidra 反编译与字面量引用定位。

## 2. 静态分析

### 2.1 `httpd` 候选扫描

- 使用 `multi_scanner` 的 `sink,credentials` 类：
  - `httpd` 得到 **31 个 overflow/cmdi 候选**，7 条 credentials 启发式命中（均非真实硬编码凭证，见 `static/httpd-multi-scan.json`）。
  - `libcmm.so` 得到 **165 个** sink 候选（见 `static/libcmm-candidates.json`）。
- **auth-logic 全函数扫描已完成（round 2）**：使用批量 Ghidra 对 394 个函数清单做一次反编译；其中 **273 个真实代码函数**成功反编译并应用认证规则，**121 个是 import/PLT thunk**（Ghidra 无函数体），**0 命中**。结果见 [httpd-auth-scan.json](evidence/2027-01-01-tl-wr841n-v14-fresh-fullchain/static/httpd-auth-scan.json)。该规则仅覆盖 HMAC 前缀比较形状，0 命中不等于不存在其他认证缺陷。
- `httpd` 31 个候选、函数清单、字符串引用和 Ghidra 反编译分别保存为：
  - [httpd-candidates.json](evidence/2027-01-01-tl-wr841n-v14-fresh-fullchain/static/httpd-candidates.json)
  - [httpd-candidates-decomp.txt](evidence/2027-01-01-tl-wr841n-v14-fresh-fullchain/static/httpd-candidates-decomp.txt)
  - [httpd-functions.txt](evidence/2027-01-01-tl-wr841n-v14-fresh-fullchain/static/httpd-functions.txt)
  - [httpd-stringrefs.txt](evidence/2027-01-01-tl-wr841n-v14-fresh-fullchain/static/httpd-stringrefs.txt)
  - [httpd-http_parser_main.c](evidence/2027-01-01-tl-wr841n-v14-fresh-fullchain/static/httpd-http_parser_main.c)

### 2.2 模型复核

将 31 个候选的“函数签名 + 接收器上下文摘录”发送给配置的模型，要求返回 `keep/drop_summary/limitations`。首次 4,096 与 8,192 token 输出都被模型内部推理占满（`finish_reason=length`），提高到 32,768 后成功返回；记录在 [model-static-ledger.json](evidence/2027-01-01-tl-wr841n-v14-fresh-fullchain/static/model-static-ledger.json)、[model-static-input.json](evidence/2027-01-01-tl-wr841n-v14-fresh-fullchain/static/model-static-input.json)、[model-static-review.json](evidence/2027-01-01-tl-wr841n-v14-fresh-fullchain/static/model-static-review.json)。

模型保留 6 个：`http_cgi_main` (0x40b464)、`http_rpm_auth_main` (0x40c310)、`sub_4096A0`、`sub_40E218`、`sub_40E6D4`、`http_parseDescStr` (0x40b234)。模型说明仅为复核优先级，不是漏洞结论；人工复核如下。

### 2.3 `httpd` 人工复核要点

1. **`http_cgi_main` (0x40b464)** — `/cgi?` action packet 中央解析器。
   - 请求体按 action 头和数据行读入 `local_1f80[8000]`；读入量用 `local_3c` 递减，剩余为 0 时若非最后一行则报错。
   - 描述串尾部检查 `0x7e`，再 `strcpy` 到 `auStack_2000[128]`；分析长度后未发现该处越界。
   - `popen` 路径在 `http_rpm_updateWlThroughput_0`，命令为常量 `ifconfig ra0`，未见请求控制。
   - **未确认可利用的溢出**；`/cgi/auth`、`/cgi_gdpr` 等后续 handler 仍需单独看。

2. **`http_rpm_auth_main` (0x40c310)** — `/cgi/auth` 密码修改/登录 handler。
   - `oldPwd` 来自 `http_parser_getEnv`；只有 `oldPwd` 与当前配置密码相等时才进入 `sprintf(auStack_1f58, "adminName=%s\nadminPwd=%s\n", name, pwd)`。
   - `auStack_1f58` 为 8,000 bytes；请求属性总缓冲 `local_1f80` 同为 8,000 bytes，且同名 action 必须同时携带 `oldPwd`。输出键 `adminName=`/`adminPwd=` 比输入键 `name=`/`pwd=` 合计多 10 字节、但省去 `oldPwd` 行；仅在 `oldPwd` 极短（空/1 字符）时理论上可能略超 8,000 bytes，且要求旧密码校验通过。
   - 这是**窄窗口的栈缓冲区溢出候选**，未被动态确认，也与模型说明一致：需要继续核对精度、配置默认值与认证条件。

3. **`FUN_0040e6d4` (0x40e6d4)** — `/cgi_gdpr` 加密请求的 action 属性解析器。
   - 普通路径中，属性解析并对 `\` 开头的 ANSI 变量做 `http_tool_getAnsi` → `strcpy`；`http_cgi_main` 的同类路径有 `(char *)0x1f3f < ...` 的 8000 上限检查，而本函数中**未见对应长度检查**。
   - 该函数把结果写入 `http_cgi_gdpr_main` 的 `auStack_1f7c[8004]` 栈缓冲区；若长属性行与 ANSI 展开叠加，理论上可越过 8,000 bytes 的剩余预算。
   - 进入该路径前有 RSA/AES/sign/会话校验（`sign=`、`data=`、`aes_getKey` 等），因此**需要有效加密会话**；本轮未动态验证；这是与 CVE-2026-9105 类似“认证后栈溢出”的候选路径之一，但未建立 CVE 对应关系。

4. **`FUN_0040e218` (0x40e218)** — GDPR 响应构造器。
   - 用 `strcpy`/`strncat`/`strcat` 向 `http_buf_getptr` 返回的缓冲区追加内容；未见对目标缓冲区剩余容量的显式检查。是否可被请求长度放大，需要继续看 `http_buf` 分配与调用链；本轮未验证。

5. **`http_parseDescStr` (0x40b234)** — 描述串解析。
   - `sscanf` 固定 12 个 `%u` 写入 `local_40[12]`；后续遍历循环条件中可多读一个 int，属于越界读风险；未发现明确的越界写或控制流影响，列为低优先级。

6. **`sub_4096A0`** — 使用 `testarg` (<65 字节) + `http_tool_jsEscape` + `sprintf`。IDA 中没有任何代码或数据引用，可能是未使用/测试函数；模型曾保留，但人工复核将其降级为**可达性未证明**。

7. **`http_parser_main` (0x405eec)** — 头部与 multipart 解析。
   - Host 头通过 `cstr_strncpy(..., 0x200)` 写入 0x200 字节静态缓冲区；未发现旧版那种直接无界复制。
   - multipart `boundary=` 通过 `strncpy(&DAT_00441fe0, pcVar8, 0xff)` 加显式 NUL 写入 0x104 字节全局区；该明显边界路径有界。
   - Referer/Host 组合逻辑较复杂（含 `tplinklogin.net`、LAN IP 比对、`getsockname`）；本目标版本 (261225) 已晚于 CVE-2025-9014 的“before 250908”范围，未再动态复测。
   - 结论：**未确认 CVE-2019-17147 或 CVE-2026-76651 的对应缺陷**；但 HTTP 动态测试被阻塞，不能据此排除其他输入路径。

### 2.4 `libcmm.so` 关键路径与 CVE 对照

- **CVE-2022-25073：`dm_fillObjByStr` (IDA 0x78e10 / Ghidra 0x88e10)**
  - 调用关系：`http_cgi_main` → `rdp_setObj` (0x13b3c, 调用点 0x13c80) → `dm_fillObjByStr`；请求属性可进入该路径。
  - 目标代码的检查：键名长度 `>0x40` 拒绝；值在换行分支 `iVar6 > 0x8fc` 拒绝、无换行分支 `strlen > 0x8fb` 拒绝；随后拷贝到 `auStack_970[67]` 与 `auStack_92d[2301]`。
  - 判定：**4.18 所用的无界键/值拷贝模式在该 4.19 构建中已出现显式长度上限；CVE-2022-25073 未复现，静态上呈缓解状态。** 未做动态验证。
- **CVE-2018-12577 / CVE-2020-35576：ping/traceroute 命令注入**
  - `rsl_setIppingDiagObj`、`rsl_setTracerouteDiagObj` 对 host 字段做允许字符循环：ASCII 字母数字、`-`、`.`，长度上限 `0x100`；不满足即拒绝。
  - `rsl_ipping_start` / `rsl_traceroute_start` 从对象读出后调用 `oal_startPing` / `oal_startTraceRoute`；这两者用 `snprintf` 构造命令字符串并通过 `util_execSystem` 调 `system`。host 字段在进入前已受允许字符约束。
  - 判定：**经典 host 参数 shell 注入在静态上被白名单阻断**；其他数字/接口字段未逐一证明，HTTP 动态验证阻塞。
- **CVE-2026-102294：IPv6 WAN Gateway 命令注入（round 2 静态复核）**
  - `libcmm` 中确实存在 `route -A inet6 add default gw %s dev %s` 等命令模板，并由 `oal_setIp6DefaultRoute` 调用 `util_execSystem`。
  - 但 `oal_setIp6DefaultRoute` 在构造命令前先调用 `util_checkShellCmdInjectStr(param_1)` 和 `util_checkParameter(param_2)`；未通过时只记录日志、不执行命令。目标构建中存在显式 shell 注入与参数检查；未探索检查绕过，也未动态验证。
- `libcmm` 165 个 sink 候选中还包含 `util_execSystem*`、`dm_fillStrByObj`、IPv6/WAN/TP 规则等函数；它们不是本轮确认结果，留待后续静态/动态核查。

### 2.5 `ated_tp` / `tddp` 关键路径

- `ated_tp` 为网络诊断服务：`main` (0x400c90) 默认监听 **TCP 5000**（失败时回退 5001），接受行式命令。
- `process_iwpriv_cmd` (0x402438)：
  - `iwpriv ra...`：走 `FUN_00401710` 的私有 ioctl 分发；
  - `ifconfig ra...`（3 个 token）：调用 `getCmdResults(param_1, 0, out, outlen)`；
  - `disable_printk`：执行常量 `system("echo 4 4 1 7 > /proc/sys/kernel/printk")`。
- `getCmdResults` (0x402a14) 先调用注入过滤 `FUN_00402710`，通过后执行 `popen(param_1, "r")` 并读取输出。
- 过滤器 `FUN_00402710` 检查的字符/组合包括 `";` / `;"`、`$(` / `)`、`;`、换行、反引号、`&`、`||`、`|`、`$IFS` 等，但实现存在缺陷：
  - 对单字符对（如 `;` 对 `;`、`|` 对 `|`）要求“找到第二次出现”才触发；**单次出现的 `;` 或 `|` 不会触发**。
  - 行协议要求末尾 `\n`，而 `strtok_r` 在过滤前已去掉换行，因此“`|`+换行”“`$IFS`+换行”这些成对检查不会命中。
- `tddp` 的 `cmd_enterRfTest` (0x40847c) 两次调用 `system("ated_tp &")`，说明固件中存在由 TDDP RF 测试路径启动 `ated_tp` 的代码；但 `cos` 正常启动路径与 TDDP 认证/可达性本轮未验证。

## 3. 动态验证

### 3.1 `ated_tp` TCP/5000 命令注入（lab 复现）

环境：VM `vboxuser@192.168.56.101`，将干净 rootfs 放入 chroot，使用 qemu-mipsel user-mode 执行**未修改的 stock `ated_tp`**：

```text
chroot <rootfs> /usr/bin/ated_tp -d
LISTEN 0 5 0.0.0.0:5000
```

发送行式命令并读取响应：

| 请求 | 响应 | 结果 |
|---|---|---|
| `ifconfig ra0 up\n` | `# ` | 基线；`ifconfig` 因无无线设备返回错误，但服务正常响应 |
| `ifconfig ra0 x;echo${IFS}ATED_SEMI_OK>/var/tmp/ated_semi_marker\n` | `# ` | shell 执行重定向，marker 内容 `ATED_SEMI_OK` |
| `ifconfig ra0 x|echo${IFS}ATED_PIPE_OK>/var/tmp/ated_pipe_marker\n` | `# ` | shell 执行管道和重定向，marker 内容 `ATED_PIPE_OK` |

- 关键点：请求第三个 token 含单个 `;` 或 `|`；`$IFS` 被 shell 展开为空格，用于在不引入字面空格的条件下绕过 `SplitString` 的 3-token 计数要求。
- 服务日志可见 shell 实际执行（例如 `ifconfig: bad address 'x'`、`touch: applet not found`、`sh: can't create ...`），与两个 marker 文件的创建一致。
- 证据：[ated-evidence.json](evidence/2027-01-01-tl-wr841n-v14-fresh-fullchain/dynamic/ated-evidence.json)，相关反编译：[ated-key-decomp.txt](evidence/2027-01-01-tl-wr841n-v14-fresh-fullchain/static/ated-key-decomp.txt)、[ated-stringrefs.txt](evidence/2027-01-01-tl-wr841n-v14-fresh-fullchain/static/ated-stringrefs.txt)、[tddp-stringrefs.txt](evidence/2027-01-01-tl-wr841n-v14-fresh-fullchain/static/tddp-stringrefs.txt)。
- **边界**：
  - 本测试是在 lab 中手动启动 `ated_tp`，不是 stock 设备正常开机后的监听状态；`tddp` 中虽有 `ated_tp &` 启动路径，但 `cos` 正常初始化和 TDDP 触发/认证条件未验证。
  - 因此不能声称“默认配置下远程未认证 RCE”；能确认的是：**当 `ated_tp` 运行时，监听 5000 端口的该 stock 服务可被相邻网络攻击者通过过滤绕过执行 shell 命令**。
  - 代码路径/组件与 **CVE-2023-39471**（TL-WR841N ated_tp command injection，network-adjacent，未认证）以及 **CVE-2022-42433**（V14 220121 ated_tp，认证可绕过）同类；NVD 对 2023-39471 未给出明确修复版本，目标 261225 仍包含该服务与可绕过过滤器，但精确 CVE-to-build 对应关系未确认。

### 3.2 HTTP 服务启动阻塞（未完成 HTTP 动态验证）

- 直接 `chroot rootfs /usr/bin/httpd /web/`：qemu 报 `uncaught target signal 11 (Segmentation fault)`。
- 在 VM 内用 `qemu-mipsel-static -strace` 观察：`httpd` 调用 `dm_shmInit(0)` → `shmget(1234, 0, IPC_CREAT|0666)` 在 qemu-user 下返回 `EINVAL`；随后空指针崩溃。
- 实验性 lab 补丁（仅 `runs/wr841n-20270101/libcmm.lab-shm.so`，未改 stock 镜像）让 `dm_shmInit` 强制 create 路径并以 `NULL` 地址 `shmat`：shmget（409600 bytes）、`shmat`、`semget/semop` 均成功；但 qemu 下新建的共享内存是空的，`httpd` 继续在 `dm_getObjNode`/`dm_getObj` 崩溃（gdb backtrace 已保存）。
- **round 2 修正与进一步测试**：之前 `cos` 报 `cmem_initSharedBuff`/`cos_init` 失败，根因是早期实验遗留的 SysV 共享内存 key `0x3a9a`（15002，327684 bytes）仍存在，`IPC_CREAT|IPC_EXCL` 因 EEXIST 失败。清掉该段后，`cos` 通过 cmem/dm 初始化并创建了 key `0x3a9a`/`0x4d2`，启动 `igmpd`/`ntpc`/`dyndns`/`noipdns`/`cmxdns` 子进程；随后因 qemu 下 `swRegRead`/`swRegWrite` ioctl（0x89f1/0x89f2）返回 ENOSYS 而循环。给 lab `libcmm` 副本增加 swReg 绕过补丁后，`cos` 继续执行网络配置，但卡在对 `eth0.6` 的 `SIOCGIFINDEX`（No such device）与 `sendto` ECONNREFUSED，最终仍未启动 `httpd`，没有 HTTP 监听端口。
- 结果：本轮**仍未能启动 stock-like HTTP 服务**；阻碍已从 SysV shm 澄清为缺少真实 MT7628 内核/交换机/网络接口。Host/Referer/multipart/CGI/auth 的 HTTP 层动态测试均未执行；HTTP 相关结论仅为静态候选/缓解证据。
- 证据：[httpd-startup-blocker.json](evidence/2027-01-01-tl-wr841n-v14-fresh-fullchain/dynamic/httpd-startup-blocker.json)、[wr-gdb.log](evidence/2027-01-01-tl-wr841n-v14-fresh-fullchain/dynamic/wr-gdb.log)、[wr-strace6.log](evidence/2027-01-01-tl-wr841n-v14-fresh-fullchain/dynamic/wr-strace6.log)、[wr-cos2.log](evidence/2027-01-01-tl-wr841n-v14-fresh-fullchain/dynamic/wr-cos2.log)、[wr-cos5.log](evidence/2027-01-01-tl-wr841n-v14-fresh-fullchain/dynamic/wr-cos5.log)、[wr-cos-strace-excerpt.log](evidence/2027-01-01-tl-wr841n-v14-fresh-fullchain/dynamic/wr-cos-strace-excerpt.log)。

## 4. CVE 后验（本地 NVD 54 条 TL-WR841N 命中）

全量匹配与逐条说明见 [wr841n-nvd-matches.json](evidence/2027-01-01-tl-wr841n-v14-fresh-fullchain/cve/wr841n-nvd-matches.json)。重点判断：

| CVE | 版本/组件 | 本目标判断 |
|---|---|---|
| **CVE-2022-25073** | V14 0.9.1 4.18，`dm_fillObjByStr` 栈溢出，未认证 | 4.19 目标代码中该函数有 key/value 显式长度上限；**静态上已缓解，未复现** |
| **CVE-2018-12577** | V13 4.16，ping/traceroute 认证后盲命令注入 | 目标 ping/traceroute host 字段有允许字符校验；**经典注入路径静态上被阻断，未动态验证** |
| **CVE-2020-35576** | V13 JP traceroute 命令注入 | 同上，host 白名单；未动态验证 |
| **CVE-2019-17147** | Host 头固定缓冲溢出，未指定版本 | `http_parser_main` 的 Host 复制有 0x200 边界；**未见无界复制，未动态验证** |
| **CVE-2022-42433 / CVE-2023-39471** | ated_tp 命令注入（V14 220121 / 未指定修复版本） | **当 ated_tp 运行时 lab 动态复现命令注入**；stock 默认启动/端口暴露与精确 CVE 对应未验证 |
| **CVE-2023-36489** | JP V14 < 230506，未认证相邻命令执行 | 组件未在描述中指明；可能是 ated_tp，但未确认 |
| **CVE-2025-9014** | V14 before 250908 的 Referer 空指针 DoS | 目标 261225 晚于修复阈值；未复测 |
| **CVE-2026-3227** | V14 配置导入命令注入，认证后 | 目标有 `/cgi/confup`/config 路径；本轮未静态追踪/动态验证 |
| **CVE-2026-3622 / 76649 / 76650** | UPnP 读越界/空指针 DoS | 3622 的目标版本晚于阈值；UPnP 未测试 |
| **CVE-2026-76651** | 内嵌 HTTP 服务 multipart boundary 缓冲溢出，未认证 | 明显 boundary 复制有 `strncpy(...,0xff)` + NUL；CVE 对应路径未确认，HTTP 动态阻塞 |
| **CVE-2026-9105** | V14 Web 管理接口认证后栈溢出 | 静态候选：`http_rpm_auth_main` 的 8000 字节 `sprintf` 与 GDPR `FUN_0040e6d4` 缺失 ANSI 长度检查；**未确认 CVE 对应与动态可利用性** |
| **CVE-2026-102294** | IPv6 WAN Gateway 认证后命令注入 | `libcmm` 存在 `route -A inet6 add default gw %s dev %s` 模板，但 `oal_setIp6DefaultRoute` 在 `util_execSystem` 前调用 `util_checkShellCmdInjectStr` 与 `util_checkParameter`；**静态缓解证据，未探索绕过、未动态验证** |
| CVE-2026-0834 / 5039、CVE-2017-9466 | V13/V8 TDDP | 非本硬件/版本，未测试 |
| 其他旧版（2020-8423、2022-30024、2024-9284、2025-9377 等） | V10/V11/V12、WR841ND、MS V9 | 与 V14 目标不同，未作为本目标结论 |

## 5. 工具与测试

- `mango/tools/firmware_extract.py` 新增：
  - SquashFS 4.0 superblock 解析与多候选探测（little-endian、大端支持、边界/块大小/压缩类型校验）；
  - 调用外部 `unsquashfs -o <offset> -d <rootfs>` 提取嵌入式 SquashFS，并记录 entries/files/sha256；
  - TP-Link `ver. 2.0` 厂商头识别（manifest 记录，不影响原有 uImage/LZMA/CPIO 流程）；
  - `sha256_file` 流式计算，`--unsquashfs` 可选覆盖工具路径。
- `tests/test_firmware_extract.py` 新增 4 个测试：
  - 大小端 superblock 解析；伪 magic 跳过与超界拒绝；嵌入式 SquashFS 触发 `unsquashfs` 与 manifest/文件/符号链接记录；缺失工具与命令失败错误。
- 真实镜像验证：在 VM 中用 `unsquashfs` 对 `TL-WR841Nv14_US_0.9.1_4.19_up_boot[261229-rel10890]_2026-12-28_11.02.31.bin` 运行新提取器，成功产出 `vendor-header` + `squashfs` 步骤（offset `0x100200`、xz、553 inodes、462 entries、361 个常规文件）；manifest 见 [firmware-extract-manifest.json](evidence/2027-01-01-tl-wr841n-v14-fresh-fullchain/firmware-extract-manifest.json)。实现过程中修复了一个真实问题：`extract_squashfs` 不应预先创建目标目录，否则 `unsquashfs` 会以 “File exists” 失败。
- `mango/tools/auth_logic_scan.py`（round 2）新增通用 **批量 Ghidra** 路径：`scan_ghidra()` 一次调用 `GhidraDecompiler.decompile(地址列表)` 后应用认证规则，`read_function_inventory()` 读取 `0xADDR name size` 清单，CLI 支持 `--backend ghidra-bulk --binary ... --function-list ...`；将 import/PLT thunk（Ghidra `no function containing`）单独计为 `skipped_no_function`，避免误报覆盖不足。
- `tests/test_auth_logic_scan.py` 新增 4 个测试：thunk 计数与命中、`max_functions` 截断、全部失败时的 `coverage_ok=False`、函数清单读取。
- 用新 CLI 对 `httpd` 实测：394 个清单项 → **273 个真实函数反编译并扫描，121 个 thunk 跳过，0 错误，0 命中**；JSON 保存在 [httpd-auth-scan.json](evidence/2027-01-01-tl-wr841n-v14-fresh-fullchain/static/httpd-auth-scan.json)。
- 测试结果：全量 `unittest` **Ran 1032 tests, OK (skipped=10)**；代码变更仅通用提取器、认证扫描工具与测试，不含目标专用逻辑。

## 6. 状态分类

### 已确认（lab 条件下，证据可复现）

- **`ated_tp` TCP/5000 命令注入**：stock 二进制未修改；单 `;` 或 `|` 绕过 `FUN_00402710` 注入过滤，`echo` 重定向创建 marker；见 §3.1。属于“服务运行时可利用”，不代表默认启动状态已验证。
- **`dm_fillObjByStr` 4.18 无界拷贝模式已在 4.19 静态缓解**（CVE-2022-25073 未复现）。
- **ping/traceroute host 字段白名单**（CVE-2018-12577 / 2020-35576 经典注入静态缓解）。
- **Host 头 0x200 边界复制、multipart boundary 0xff+NUL 复制**（相关 CVE 未复现）。
- **IPv6 默认路由 shell 注入检查（CVE-2026-102294 相关路径）**：`oal_setIp6DefaultRoute` 在 `util_execSystem` 前调用 `util_checkShellCmdInjectStr` 与 `util_checkParameter`；属静态缓解证据，未探索检查绕过。
- **httpd 认证逻辑规则扫描（round 2）**：273 个真实函数、0 命中；这是针对 HMAC 前缀比较形状的单一启发式规则，不是完整认证审计。

### 未验证 / 仅有静态候选

- `http_rpm_auth_main` `/cgi/auth` 的 8000 字节 `sprintf` 边界候选（需有效旧密码与精确长度）。
- GDPR `FUN_0040e6d4` ANSI 展开缺少长度检查的栈溢出候选（需有效加密会话）。
- `FUN_0040e218` 的 HTTP 输出缓冲拼接溢出候选。
- CVE-2026-3227、CVE-2026-9105、CVE-2026-76651 的精确目标适用性，以及 CVE-2026-102294 相关 `util_checkShellCmdInjectStr`/`util_checkParameter` 检查是否可绕过。
- ated_tp 是否在 stock 正常启动时监听、以及 TDDP `cmd_enterRfTest` 的认证/触发条件。

### 不可达 / 阻塞

- 当前 qemu-user 环境下，SysV 共享内存问题可用 lab 补丁绕过，但 `cos` 仍需真实 MT7628 内核网络接口（`eth0.6`）与交换机 ioctl 才能完成服务启动；`httpd` 未被启动，所有 HTTP 层动态探测未执行。

## 7. 证据与复现入口

- 证据目录：[docs/evidence/2027-01-01-tl-wr841n-v14-fresh-fullchain](evidence/2027-01-01-tl-wr841n-v14-fresh-fullchain/README.md)
- `runs/wr841n-20270101/`（未提交）保留实验脚本与 lab 补丁（含 `libcmm.lab-shm.so`、`libcmm.lab-shm-sw.so`、`httpd.lab-nodaemon`）；
- 代码提交：`mango/tools/firmware_extract.py`、`tests/test_firmware_extract.py`、`mango/tools/auth_logic_scan.py`、`tests/test_auth_logic_scan.py` 与本文/证据。
- 未提交任何固件二进制、`runs/` 实验产物、VM 密钥或旧无关改动。
