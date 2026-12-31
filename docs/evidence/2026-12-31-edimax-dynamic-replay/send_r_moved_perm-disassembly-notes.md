# `websRedirect` / `send_r_moved_perm` 反汇编核查记录

日期：2026-12-31
二进制：`/bin/webs`（SHA-256 `8dccd5230765576d34a3b79fcf2d5955e732892a78b3e016c4f4ca79c3a09958`）
目的：核查 `formiNICWpsEnable` / `formAPModeSwitch` / `wiz_5in1_redirect` / `formTriggerPort` 共有的 201B→202B+ 崩溃根因。

## 1. GOT 解析

`formiNICWpsEnable` 与 `formAPModeSwitch` 的伪代码都以 `return websRedirect(a1, url);` 结束。静态 report 把该调用展开为 `websRedirect` 内的诱导 `memcpy`。

- `websRedirect` 地址：`0x414bb0`
- 反汇编：

```asm
00414bb0:  lui     $gp, 0x11
00414bb4:  addiu   $gp, $gp, -0x2f70
00414bb8:  addu    $gp, $gp, $t9
00414bbc:  addiu   $sp, $sp, -0x20
00414bc0:  sw      $ra, 0x18($sp)
00414bc4:  sw      $gp, 0x10($sp)
00414bc8:  lw      $t9, -0x7bb0($gp)
00414bcc:  nop
00414bd0:  jalr    $t9
00414bd4:  sw      $zero, 0x54($a0)
```

`$gp` 基址为 `0x521c40`；`-0x7bb0($gp) = 0x51a090`。读取二次文件中的 GOT 槽位 `0x51a090` 得到 `0x41051c`，因此 `send_r_moved_perm` 的入口地址为 **`0x41051c`**。

## 2. `send_r_moved_perm` 的反汇编观察

入口 `0x41051c`：

```asm
0041051c:  lui     $gp, 0x11
00410520:  addiu   $gp, $gp, 0x1724
00410524:  addu    $gp, $gp, $t9
00410528:  addiu   $sp, $sp, -0x19f8
0041052c:  sw      $ra, 0x19f0($sp)
00410530:  sw      $s3, 0x19ec($sp)
00410534:  sw      $s2, 0x19e8($sp)
00410538:  sw      $s1, 0x19e4($sp)
0041053c:  sw      $s0, 0x19e0($sp)
```

栈帧大小约 `0x19f8`（6648B）。函数内关键调用/字符串：

- `0x410548` 起调用 `websWrite`（`0x407e60`）写入 `HTTP/1.0 302 Redirect\r\n`、`Content-Type: text/html\r\n`、`Location: `（字符串来自 `0x4b0000 + 0x4c94/0x4cac/0x361c`）。
- `0x4105b8`：`a0 = URL`，`a1 = sp+0x18`，调用 `0x4083b0`（URL 转义/处理函数），随后把返回结果写入响应。
- `0x410628` / `0x410634` 附近：目标 `s2 = sp+0x1918`，格式串 `0x4b0000 + 0x4cd0 = "http://%s/%s"`；对非 `http://` 开头的 URL 拼接 `http://<host>/<url>`。
- `0x41066c` 附近：目标 `s3 = sp+0x1818`，格式串 `0x4b0000 + 0x4ce0` 为 HTML 跳转正文（含 `<a href="%s">`）。
- 保存寄存器位于 `sp+0x19e0`–`sp+0x19f0`；`s2 = sp+0x1918` 到该区域仅约 200B，与动态测试的 **201B 正常 / 202B+ 崩溃** 阈值一致。
- `0x4b2b40`、`0x4b2d70` 是 `.MIPS.stubs` 中的跳转桩；其确切 libc 名称尚未从符号表解析，但调用参数布局（目标指针、格式串、两个字符串参数）显示为格式化写入路径。

> 说明：本轮确认了 `websRedirect` 到 `send_r_moved_perm` 的调用地址和栈布局，并观察到 URL 拼接/响应格式化路径；但尚未用调试器精确定位 202B 拷贝落入的具体栈变量，也未证明返回地址可控或 RCE。

## 3. 与动态结果的关系

- `formiNICWpsEnable` / `formAPModeSwitch` 的 `wlan-url`：200B 正常，256B+ SIGSEGV；512B 3/3。
- `wiz_5in1_redirect` 的 `submiturl`：200B 正常，256/512B SIGSEGV。
- `formTriggerPort` 的 `submit-url`：201B 正常，202B SIGSEGV，203B SIGILL，204–256B SIGSEGV。

四个入口的相同阈值/相同响应形态支持“共享 `websRedirect`/`send_r_moved_perm` 栈缓冲路径溢出”的归因，而不是四个独立 handler 漏洞。
