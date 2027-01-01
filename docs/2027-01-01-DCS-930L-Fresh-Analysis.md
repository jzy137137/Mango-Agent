# D-Link DCS-930L Ax 1.15.04 Fresh 静态与动态分析

日期：2027-01-01

目标：D-Link DCS-930L 摄像机，固件 `DCS-930L_Ax_v1.15.04.bin`（原始文件位于 `D:\fw\`，本工作区 `firmware/dcs930l-1.15.04/` 保存了镜像与解包副本）。

本目标是 Archer C6 V2 / AXT1800 / Slate 7 Pro 之后的新目标；仓库内此前没有 DCS-930L 的 evidence、report、adapter 或 hints。本轮按 fresh 静态 → 模型复核 → CVE 后验 → 动态验证的顺序执行，并在提取阶段补齐了一个通用固件解包工具。

## 1. 固件与 rootfs

- 原始镜像：`DCS-930L_Ax_v1.15.04.bin`，4,194,304 bytes，SHA-256 `8a6c71c0d4c99ec7ed40c73fe21cb269c37d8f69df4aba5b85bb66fff3f85eef`
- 结构：
  - U-Boot uImage 位于偏移 `0x50000`（327,680），header CRC `0x3140173F`，image size 3,791,604 bytes，load `0x80000000`，entry `0x803B8000`，OS Linux，CPU MIPS，compression LZMA；
  - uImage payload 解压后为 6,545,864 bytes kernel（Linux 2.6.21，Alpha Networks）；
  - kernel 内偏移 `0x3DA000`（4,038,656）处还有第二个 LZMA 流，解压得到 8,043,520 bytes initramfs；
  - initramfs 是 newc CPIO 归档，SHA-256 `6a9f244887d5b04c9f5b7b81d98ca4b7a97cbfa3e49f5cc59ddbde598931f785`；rootfs 共 222 个常规文件；
  - 架构：**MIPS32 little-endian**（ELF `e_machine=8`，`qemu-mipsel` 可运行），uClibc；
  - Web 服务器：`/bin/alphapd`（MIPS32 LE ELF，532,448 bytes，SHA-256 `ba2e47c6a9c4e44d4f6a45d31e85839e979e20ebf3ea1d786005a30ae3ecdcf4`），网页位于 `/etc_ro/web/`，前端 form action 使用 `/setSystemAdmin` 等路径，CGI 模板位于 `/etc_ro/web/cgi/`；
  - 设备使用 `nvram_daemon` 和 `alphapd` 协同提供 Web 管理界面。

### 1.1 工具缺口修补：通用 U-Boot uImage / LZMA / CPIO 提取

最初本目标需要借助 VM 上的 `binwalk` 和手工 `cpio` 解包才能取得 rootfs。本轮新增：

- `mango/tools/firmware_extract.py`：自动识别 uImage、解压 uImage payload（none/gzip/bzip2/LZMA）、扫描 payload 内嵌 CPIO 或内嵌 LZMA initramfs，并安全提取 newc CPIO；拒绝 `..` 路径，跳过设备节点；
- `python -m mango.tools.firmware_extract <image> --out <dir>` CLI；
- `tests/test_firmware_extract.py`：覆盖 CPIO、uImage+LZMA+CPIO、嵌套 LZMA initramfs、路径穿越拒绝和截断 header。

用新工具对原始 DCS-930L 镜像重新解包，得到 222 个常规文件，并恢复出与人工解包一致的 `bin/alphapd`（532,448 bytes），结果见 [extraction-manifest.json](evidence/2027-01-01-dcs930l-fresh-fullchain/static/extraction-manifest.json)。

## 2. Fresh 静态阶段

### 2.1 多类扫描

对 `alphapd` 运行通用 `multi_scanner` 的 `sink,credentials` 两类：

- source-sink：**58 个候选函数**（overflow/cmdi 合并去重），候选包括 `websKernalParameter`、`uploadfirmware`、`websReadEvent`、`websConnValidateUrl`、`websCgibinProcessor`、`uploadconfig`、`websFrameProcessor`、`websAntiBruteProcessor` 等；
- credentials：3 个启发式命中，分别是 `bin/lanconfig` 的 `password: %s` 格式串、`bin/msmtp` 的 `password = %s` 配置模板、以及 `sbin/chpasswd.sh` 的 `chpasswd: no` 输出文本；均未确认硬编码可用凭证，不作为漏洞；
- 该固件 rootfs 没有 Lua/LuaQ 文件，因此 LuaQ 扫描类不适用。

证据：[multi-scan.json](evidence/2027-01-01-dcs930l-fresh-fullchain/static/multi-scan.json)、[candidates_union.json](evidence/2027-01-01-dcs930l-fresh-fullchain/static/candidates_union.json)。

### 2.2 模型静态 triage

把 58 个候选（地址、函数名、sink 引用）以及重点函数伪代码交给模型做保守 triage。模型保留 5 个动态候选：

1. **0x413738 `websKernalParameter`**：`Currenttime`/`TimeZone` 请求变量经 `sprintf` 进入 `date -s %s &`，再调用 `doSystem`；有 64 字节栈缓冲区和空格切分。
2. 0x42cff4 `uploadfirmware`：上传固件处理，含多处 `sprintf`/`sscanf` 与 `system`。
3. 0x40af3c `websReadEvent`：请求读取器，含 `strcpy` 与多个 `system`。
4. 0x41afcc `websConnValidateUrl`：URL 校验路径，含多个 `strcpy`/`strcat`。
5. 0x42e280 `websCgibinProcessor`：CGI 处理与 `system`。

模型明确列出了请求变量绑定、鉴权、可达性等证据缺口；第一次调用因 `max_tokens=2048` 截断，改为 4096 后成功，ledger 记录了这次重试。

证据：[model-static-review.json](evidence/2027-01-01-dcs930l-fresh-fullchain/model/model-static-review.json)、[model-static-ledger.json](evidence/2027-01-01-dcs930l-fresh-fullchain/model/model-static-ledger.json)。

### 2.3 静态人工复核

在模型 triage 基础上，使用 IDA MCP 与 Ghidra 12.2 headless（MIPS LE）对关键函数和请求分发路径做复核：

- **`websKernalParameter`（0x413738）**：
  - `websUrlProcessRequest`（0x41a388）在 `websSetEnv`、`websSetQuery` 之后、URL handler 循环之前直接调用 `websKernalParameter`；
  - 函数通过 `websTestVar(request, "Currenttime")` 判断参数存在，再读取 `Currenttime` 和 `TimeZone`；
  - 若无空格，直接 `sprintf(acStack_70, "date -s %s &", value)` 后 `doSystem`；若有空格则先按空格拆分并对两段分别执行；
  - `doSystem` 最终调用 `system()`；`Currenttime` 从 HTTP 请求变量进入 shell 命令，**没有在此处做 shell 元字符过滤**；
  - 该命令路径之前有一个时间比较门（当前时间 vs `getSysInfoBuffer(4)`），见 §4.2；
  - `websProcessUrlAndCheckRealm` 在 `websReadEvent` 的 header 处理路径中先于 `websUrlProcessRequest` 调用；正常路径包含 `websCheckRealm` 认证检查，因此攻击是否需要认证取决于请求路径/认证配置。
- **`/setSystemAdmin` → `sub_429270`（0x429270）**：
  - `formDefineManagement` 将 `/setform/setSystemAdmin` 注册到 `sub_429270`；
  - handler 读取请求变量 `AdminID`，经 `CheckSystemVar`/`CheckVarRange` 校验（`checkrangestring` 对 AdminID 只做 1..12 字节长度检查，允许的字符检查不足以消除单引号/分号）；
  - 在 `WriteSystemVar`、`nvram_commit` 后，handler 用 `doSystem` 执行：

    ```text
    sed -e 's/^%s:/%s:/' /etc/passwd > /etc/newpw
    ```

    其中第一个 `%s` 是旧 AdminID，第二个 `%s` 直接来自请求的 **AdminID**；之后还有 `cp`、`rm`、`chpasswd.sh` 等命令；
  - 请求 AdminID 可闭合单引号并注入 shell 命令；这与本地 NVD 的 **CVE-2025-14225** 描述一致（DCS-930L 1.15.04，`/setSystemAdmin`，参数 `AdminID`，命令注入）。
- **`FUN_00435afc`（0x435afc）与 WEPEncryption**：
  - 多个字符串引用表明 `WEPEncryption` 与 `/wireless.htm` 表单处理相关；
  - `FUN_00435afc` 将请求变量 `WEPEncryption` 经 `strcpy(&local_30, pcVar2)` 复制到仅 16 字节的栈局部缓冲区（`local_30`..`local_24`），无长度限制；
  - 这与本地 NVD 的 **CVE-2019-10999** 描述吻合（DCS 系列 `alphapd` 栈溢出，DCS-930L 2.16.01 及以下，`WEPEncryption` 参数，请求 `wireless.htm`）。
- 其他模型候选：
  - `websReadEvent` 的 `system` 调用位于 `0x40c738`、`0x40c754`、`0x40c770`，参数分别为常量 `killall -q schedule`、`killall -q mail`、`killall -q ftpputimage` 等，未发现请求控制；
  - `websCgibinProcessor` 的 `system` 参数是常量 `ls -all /var &`；
  - `uploadconfig` 的 `cp %s /var/tmpcgi` 中 `%s` 来自 `webs->file`/上传路径而非简单请求表单字段，暂列未验证候选；
  - `uploadfirmware`、`websConnValidateUrl` 未完成深度动态验证。
- 源码/反编译证据：[alphapd-ghidra-admin.json](evidence/2027-01-01-dcs930l-fresh-fullchain/static/alphapd-ghidra-admin.json)、[alphapd-ghidra-decomp.json](evidence/2027-01-01-dcs930l-fresh-fullchain/static/alphapd-ghidra-decomp.json)、[alphapd-ghidra-dispatch.json](evidence/2027-01-01-dcs930l-fresh-fullchain/static/alphapd-ghidra-dispatch.json)。

## 3. 静态后 CVE 复核

查询本地 `data/nvd.sqlite3` 中与 DCS-930L 相关的 5 条记录（查询是在 fresh 静态/模型分析之后进行，并提供独立复核）：

| CVE | NVD 描述摘要 | 与 1.15.04 目标的关系 |
|---|---|---|
| **CVE-2025-14225** | D-Link DCS-930L 1.15.04 的 `alphapd` `/setSystemAdmin`，参数 `AdminID` 命令注入，可远程利用 | **静态独立定位并动态复现**（见 §4.1） |
| CVE-2016-11021 | DCS-930L before 2.12，`SystemCommand` 参数 OS 命令注入 | 对完整 rootfs（含 `alphapd`）搜索 `SystemCommand`/`setSystemCommand`/`SetSystemCommand` 均无命中，未复现该参数路径；不排除改名的等价路径 |
| **CVE-2019-10999** | DCS 系列 `alphapd` 的 `WEPEncryption` 栈溢出，DCS-930L 2.16.01 及以下 | **静态定位 `FUN_00435afc` 并在 lab 动态复现 SIGSEGV 崩溃**（见 §4.4）；stock 认证前置条件未验证 |
| CVE-2017-7852 | DCS 系列 `crossdomain.xml` 通配符导致 Flash/CSRF 风险 | rootfs 中确实存在通配符 `allow-access-from domain="*" secure="true"`；未做 CSRF 利用验证 |
| CVE-2026-108971 | DCS-930L B1.08B4 应急恢复 bootloader 签名校验问题 | 目标为 Ax 1.15.04，硬件/固件构建不同；本次未分析 bootloader 区域，不能据 NVD 直接声称适用 |

另查询本地 NVD 的 `websKernalParameter` / DCS-930L `Currenttime` 命令注入：本地库中没有与该目标匹配的条目；检索到的 `Currenttime`/`date -s %s` 条目属于其他产品/其他漏洞类别（WebKit、TRENDnet 栈溢出、TOTOLINK 命令注入），不能据此把本目标的 `websKernalParameter` 路径当作已知 CVE。

证据：[dcs930l-nvd-matches.json](evidence/2027-01-01-dcs930l-fresh-fullchain/cve/dcs930l-nvd-matches.json)。

## 4. Fresh 动态验证

### 4.1 运行环境与 lab 插桩边界

在 VM 上使用 `qemu-mipsel` binfmt + chroot 启动 rootfs。原始 `alphapd` 启动链有两个环境前置问题：

1. `nvram_daemon` 在缺少真实 MTD/GPIO 设备时初始化失败并退出，导致 `alphapd` 等待 `/var/run/nvramd.pid` 超时；
2. `alphapd` 从 sysinfo/nvram 读取不到 LAN IP，启动时报 `Can't get lan ip from sysinfo!` 并退出。

为进行动态验证，在 **lab 副本**上做了以下最小插桩（原目标二进制未修改）：

- `nvram_daemon`：把 6 条初始化失败跳转 NOP 掉（文件偏移 `0x4b20, 0x4b3c, 0x4b58, 0x4b74, 0x4b90, 0x4bac`），使 daemon 保持运行并写入 pidfile；
- `alphapd`（IP 回退补丁）：在文件偏移 `0x8e60/0x8e68` 把 LAN IP 读取结果替换为指向已有字符串 `127.0.0.1`（虚拟地址 `0x46c938`），使 Web 服务可在 `0.0.0.0:80`/`443` 启动；
- `alphapd`（仅 Currenttime 时间门测试）：额外 NOP 文件偏移 `0x138f4/0x138fc` 的分支，以强制进入 `websKernalParameter` 的时间比较后命令路径。

补丁与原始/补丁后 SHA-256 记录于动态证据 JSON。`alphapd` 启动后 `GET /` 和 `/home.htm` 返回 HTTP 200，服务端 `Server: alphapd`，`GET /cgi/system.cgi` 可返回配置模板。

### 4.2 CVE-2025-14225：AdminID 命令注入（lab 动态复现）

使用仅含 IP 回退补丁的 `alphapd`（不含时间门补丁），向 `/setSystemAdmin` 发送：

```text
POST /setSystemAdmin
AdminID=';:>/tmp/b;#
ConfigSystemAdmin=Apply
ReplySuccessPage=advanced.htm
ReplyErrorPage=errradv.htm
```

结果：

- HTTP **200**；
- `tmp/b`（chroot 内 `/tmp/b`）被创建；
- 服务端日志出现 `sed: unmatched '/'`、`cp: cannot stat '/etc/newpw'`、`chpasswd: no user name`；
- 后续 `GET /cgi/system.cgi` 返回的 `AdminID` 已是反射后的注入内容；
- 与静态路径 `request AdminID → sed doSystem` 对应，确认该 handler 在 lab 环境中可执行任意 shell 命令。

**边界**：lab 的 nvram 默认值为空 `AdminID`/`AdminPassword`，所以该 POST 在本 lab 中未遇到认证挑战；这不代表 stock 固件无需认证。目标版本 1.15.04 与 NVD CVE-2025-14225 描述精确匹配；但 stock 认证前置条件和端到端远程利用未验证。

补充尝试：仅通过 `/setSystemAdmin` 将 `AdminID` 设为 `admin`（不设置 `AdminPassword`）后，`/cgi/system.cgi` 与 `/advanced.htm` 仍无认证挑战；由于未能提供可通过服务端 AES 解码的 `AdminPassword`，lab 无法建立带非空密码的 stock-like 认证状态，因此 stock 认证行为仍标记为未验证。

进一步尝试（成功设置非空密码）：用目标 `etc_ro/web/function.js` 的 `EncryptPass("labpass","1234567890123456")` 生成 AES 测试密文后，`POST /setSystemAdmin`（`AdminID=admin`、`AdminPassword=<密文>`、`SessionKey=...`、`ConfigSystemAdmin=Apply`）成功使 `/cgi/system.cgi` 回显 `AdminID=admin`、`AdminPassword=labpass`；但随后 `/advanced.htm` 仍未返回认证挑战，带 `admin:labpass` Basic 认证也返回 200。`websStartAuthentication` 另有 `AccessControlEnable`/`UserID1..8` 用户列表路径，lab 未初始化该部分；因此只能确认服务端会解码/保存密码，不能据此声称为认证绕过，stock 认证前置条件仍未验证。证据：[dcs-auth-setup.json](evidence/2027-01-01-dcs930l-fresh-fullchain/dynamic/dcs-auth-setup.json)。

### 4.3 Currenttime 命令注入候选（lab 条件下的独立发现）

`websKernalParameter` 读取请求变量 `Currenttime` 并拼接 `date -s %s &` 到 `doSystem`。测试：

```text
GET /?Currenttime=x%3Btouch%24%7BIFS%7D%2Ftmp%2Fc
```

- 仅在 IP 回退补丁的 `alphapd` 上：HTTP 200，`/tmp/c` **不存在**（时间门未满足）；
- 在额外 time-gate 补丁的 `alphapd` 上：HTTP 200，`/tmp/c` **被创建**；服务端日志出现 `date: invalid date 'x'`；
- 说明请求字段到 `system()` 的代码路径真实存在；但目标 stock 的 `.getSysInfoBuffer(4)` 时间门是否能在攻击者请求下满足、以及 stock 认证状态，尚未验证。该路径未命中本地 NVD 中与 DCS-930L 匹配的 CVE，列为**新的候选命令注入**，不宣称已确认 stock 远程可利用。

动态证据：[dcs-evidence.json](evidence/2027-01-01-dcs930l-fresh-fullchain/dynamic/dcs-evidence.json)。

### 4.4 CVE-2019-10999：WEPEncryption 栈溢出（lab 动态复现）

使用仅含 IP 回退补丁的 `alphapd`，请求：

```text
GET /wireless.htm?WEPEncryption=abc        -> HTTP 200，size 24372，服务仍存活
GET /wireless.htm?WEPEncryption=<A*400>    -> HTTP 200，size 17720，随后 qemu 目标 SIGSEGV
```

长请求后 80 端口监听消失，后续 `GET /` 返回 connection refused；服务日志末尾为：

```text
qemu: uncaught target signal 11 (Segmentation fault) - core dumped
```

这与静态复核的 `WEPEncryption → strcpy(&local_30, ...)`、以及 NVD CVE-2019-10999 的 `WEPEncryption` 栈溢出描述一致。**边界**：NVD 描述为“remotely authenticated attacker”；lab 的 nvram 默认为空，未遇到认证挑战，stock 固件的认证前置条件尚未验证；本测试只确认了 lab 环境下的崩溃，没有做 PC/偏移或代码执行控制。

动态证据：[dcs-wep-evidence.json](evidence/2027-01-01-dcs930l-fresh-fullchain/dynamic/dcs-wep-evidence.json)；静态复核：[alphapd-wep-review.json](evidence/2027-01-01-dcs930l-fresh-fullchain/static/alphapd-wep-review.json)、[alphapd-wep-review.txt](evidence/2027-01-01-dcs930l-fresh-fullchain/static/alphapd-wep-review.txt)。

## 5. 状态分类

### 已确认

- D-Link DCS-930L Ax 1.15.04 为 MIPS32 little-endian、initramfs CPIO 架构；新解包工具可重现 222 个常规文件的提取；
- `/setSystemAdmin` 的 `AdminID` 注入：静态独立定位 + lab 动态 marker 复现；与 **CVE-2025-14225** 匹配；
- `/wireless.htm` 的 `WEPEncryption` 栈溢出：静态定位 `FUN_00435afc` + lab 动态 SIGSEGV 复现；与 **CVE-2019-10999** 匹配；未做代码执行控制；
- `websKernalParameter` 的 `Currenttime` 命令拼接路径：静态定位 + lab（绕过时间门）动态 marker 复现；作为候选新命令注入记录；
- `multi_scanner` 58 个候选和 credentials 3 个启发式命中（后者均非真实凭证）；
- 全量测试：见 §6；新增解包工具测试通过。

### 未验证 / 边界

- **CVE-2025-14225 的 stock 认证前置条件与真实网络远程利用**未验证；lab 中无认证挑战来自空 nvram 默认值；
- **CVE-2019-10999 的 stock 认证前置条件、PC/偏移和代码执行控制**未验证；lab 中只确认 SIGSEGV 崩溃；`CVE-2016-11021` 的 `SystemCommand` 字符串在 rootfs 中不存在，未能复现；
- **Currenttime 命令注入的 stock 时间门可达性**、认证要求未验证；需要 stock nvram/sysinfo 状态或能设置 sysinfo 时间的前置操作；
- 模型保留的 `uploadfirmware`、`websConnValidateUrl`、`websReadEvent`、`websCgibinProcessor` 未全部完成动态验证；其中 `websReadEvent`/`websCgibinProcessor` 的已见 `system` 参数是常量，`uploadfirmware`/`websConnValidateUrl` 仍有未验证的溢出/路径假设；
- CVE-2016-11021 未复现（rootfs 中无 `SystemCommand` 字符串）；CVE-2017-7852 的 CSRF 影响未验证；CVE-2026-108971 对应不同构建/硬件，未分析；
- 未声称存在默认未认证远程 RCE；未对真实设备/flash 做任何修改。

## 6. 工具修改与回归

- 新增 [firmware_extract.py](mango/tools/firmware_extract.py) 与 [test_firmware_extract.py](tests/test_firmware_extract.py)；
- 复用了上一轮加入的 Ghidra headless fallback / IDA 静态工具链；
- 全量测试在新增测试后运行并记录：**1024 tests OK（skipped=10）**（以最终测试日志为准）。

证据目录：[2027-01-01-dcs930l-fresh-fullchain](evidence/2027-01-01-dcs930l-fresh-fullchain/)。
