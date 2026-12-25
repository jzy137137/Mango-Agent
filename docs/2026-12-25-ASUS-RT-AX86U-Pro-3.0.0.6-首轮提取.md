# ASUS RT-AX86U Pro 3.0.0.6.102_37436 — 新固件首轮提取

## 选择

继 M60、M32 后选一个未测过的固件：`asus-rt-ax86u-pro`（2026-12-21 下载，之前只有 zip/pkgtb，没有任何 docs 或 runs）。
目标 `/usr/sbin/httpd`，以及后续多类扫描、动态和论文回灌。

## 提取事实

- pkgtb: `RT-AX86U_PRO_3.0.0.6_102_37436-g5a1fb9f_476-gaed2e_nand_squashfs.pkgtb`，65,797,544 bytes
- firmware SHA-256: `b25ba9c81b4d42ea6727e076cf1fe930c09618a2ed406a8894667716721f46a8`
- 开头 FDT magic；SquashFS magic `hsqs` 在 file offset **0xa51da8 (10821032)**
- VM: `unsquashfs -o 10821032 -d rootfs <pkgtb>` → 2794 files / 254 dirs / 748 symlinks，rootfs 约164M
- 目标 `/usr/sbin/httpd`: 791,544B, ELF 32-bit LSB ARM EABI5, dynamically linked, stripped
- httpd SHA-256: `6fc4777807a68229712aeb3b128660ea03063de8ab0e0a73f0835aa029ad0e0a`
- 主机工作副本：`runs/asus-rt-ax86u-pro-20261225/httpd`；VM rootfs 完整：
  `/home/vboxuser/cross-fw/asus-rt-ax86u-pro/rootfs`

## 已完成的第一类扫描：credentials

- `multi_scanner.scan_credentials` 在 VM rootfs 上：**78 条候选**
- 全部是 `usr/sbin/samba_multicall`、`usr/bin/afppasswd`、`acme.sh`、`chilli_opt`、`wget` 等
  的帮助文本/格式化串（`password: %s`、`passwd: ...` 等）
- **没有 admin/admin 或 MQTT 命中**，不能当软编码凭据；属于高噪声候选。
- 本结论仅说明 credentials 这类启发式扫描结果，不代表固件安全。

## 下一步/阻塞

- 首轮多类静态扫描（source→sink union、auth-logic 全函数盲扫）需要 IDA 加载新的
  `runs/asus-rt-ax86u-pro-20261225/httpd`（32-bit ARM）。
- 当前 IDA MCP 仍加载 M32 1.11B02；尚未切换，source→sink/auth-logic 未跑。
- 随后才做 Study、动态场景、CVE 对照和回灌（论文素材/工具）。
- local Windows 解包 rootfs 时某些路径无效导致 symlink 缺失，**不影响**权威 VM rootfs；
  后续扫描/动态以 VM rootfs 为准。


## CVE 基线（2026-12-25 NVD）

- `keywordSearch=RT-AX86U Pro` → total1：**CVE-2021-41435**（CAPTCHA brute-force protection bypass，描述覆盖 RT-AX86 Series 等；旧版本 before 3.0.0.4.386.45898）
- `keywordSearch=RT-AX86U` → total3：CVE-2020-36109（blocking_request.cgi buffer overflow，旧版 <9.0.0.4_386）、CVE-2021-41435、CVE-2021-41436（HTTP request smuggling，旧版）
- 这些 2020/2021 CVE 的版本范围在 3.0.0.6.102_37436 之前；不能直接当作当前固件适用。
- 尚未完成当前固件的 source→sink/auth-logic 扫描，所以 CVE 对照都只是基线。

## IDA 状态

- 尝试从现有 IDA 的 Open 菜单打开 ASUS：文件对话框被 CUA `USER_ACTIVE` 拒绝输入，已 Esc 关闭；
  当前 IDA 主窗口没有加载数据库，需要用户手动打开
  `D:\chatgpt\mango-agent
unssus-rt-ax86u-pro-20261225\httpd`。


## multi-scanner 实跑（IDA 加载后）

- 用时46.8s，binary hash与 metadata 一致
- source→sink union：**55**（overflow36 + cmdi25，按地址合并）
- credentials（本地rootfs副本）：78条噪声候选（与VM full scan一致的口径）
- dynamic scenarios：空（无M60/M32 profile，ASUS profile尚未写）
- **auth-logic：不能得出0 hit结论**。`auth_logic_scan` 遍历1928个函数，但
  `decompile_errors=1928`，全部因 `Hex-Rays decompiler is not available` 失败。
  为此修复工具：新增 `functions_decompiled`、`coverage_ok`、`coverage_warning`；
  全失败时明确标空结果不可作为不存在漏洞的证据。
- 备用disassembly探索：1928函数中58个函数含 `strncmp` 调用；未做可靠的寄存器/参数
  数据流确认（25个简单"has strlen"仅为探索，不作hit）。
- 原计划的全量Study未运行成功（相同原因），已停止，避免浪费55×900s。
- 下一步阻塞：需要启用32位ARM的 Hex-Rays decompiler，或实现基于disassembly的
  auth-logic/taint替代分析。当前 source→sink 也没有 Study判决。


## 32位 IDA 恢复 + full Study 结论

- 用 `C:\IDA_Pro_8.3\ida.exe`（32位IDA）加载 `runs/asus-rt-ax86u-pro-20261225/httpd_ida32`，
  Ctrl+Alt+M 启动 MCP；metadata SHA 与原 httpd 相同。
- multi-scanner复跑：耗时100.4s；auth-logic **1416/1928 成功decompile，512 errors，hits0**；
  credentials78；source-sink union55；dynamic entry空。
- `auth_logic_rules` 在成功反编译的1416个函数中无命中；因仍有512个函数没反编译，
  不能宣称“全binary无此漏洞”，但可作为本轮结论。
- full Study（55/55 report，0 failure；depth2/max-tools24/max-questions8/chain auto）：
  **keep 0 / review 6 / demoted 10 / unresolved 39**；总链58；dynamic_queue0。
- review6：sub_1D7A0, sub_4BAA8, sub_56970(keep_count2), sub_736B8, sub_8BCC0, sub_9488C。
- 没有 keep且dynamic_queue=0 → 本轮无动态验证目标；不把review当漏洞。
- 结论：ASUS RT-AX86U Pro 3.0.0.6.102_37436 首轮多类扫描+full Study完成，
  **本轮无新可上报keep**。与旧CVE（2020/2021，旧范围）不对应；需要后续调整规则/补反编译覆盖或
  换入口再测，不能判定固件安全。
