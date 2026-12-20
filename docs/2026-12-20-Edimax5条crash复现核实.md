# Edimax BR-6478AC V2 v1.23：5 条 dynamic_crash 链的重复验证

日期：2026-12-20。承接 [全量静态与动态验证](2026-12-20-Edimax全量静态规则与CVE动态验证.md)：
原全量跑出 5 条 dynamic_crash。这次对每条链只保留它自己的 `dynamic_queue`
（单链模板），在 VM 里重新跑动态、每条 **3 次**，并保留对照组。

## 重复结果

| 函数 | 崩溃参数 → sink | 原全量首次 | 3 次重复 | 有崩溃记录合计 |
|---|---|---|---|---:|
| `formL2TPSetup @0x4617e8` | `L2TPUserName → strcat[bof]` | SIGSEGV @1024B | 3/3 崩溃（2048、1024、2048B） | 4/4 次 |
| `formPPTPSetup @0x464128` | `pptpUserName → strcat[bof]` | SIGSEGV @2048B | 2/3 崩溃（第1次未复现；2048、1024B） | 3/4 次 |
| `stainfo @0x477314` | `interface → sprintf[bof]` | SIGSEGV @200B | 3/3 崩溃（1024、512、200B） | 4/4 次 |
| `mp @0x4775ec` | `command → sprintf[bof]` | SIGSEGV @512B | 3/3 崩溃（512、512、1024B） | 4/4 次 |
| `formStaDrvSetup @0x4914e8` | `rootAPmac → sprintf[bof]` | SIGSEGV @1024B | 3/3 崩溃（1024、1024、2048B） | 4/4 次 |

- 15 次重复：**14 次 dynamic_crash（SIGSEGV）**，1 次 `dynamic_unverified`
  （`formPPTPSetup` 第 1 次：所有长度都 no-crash 响应，未能验证）。
- 15 次运行的对照组全部 `no-crash`，`env_broken=false`。
- 所有请求都带 Basic auth `admin:1234`（不是未认证请求）。
- 触发长度不稳定（如 `stainfo` 从 200 到 1024B 都观察到过 crash），说明这不是
  一个固定阈值的干净边界；仍属同一输入参数可重复触发进程 SIGSEGV。
- 以上 5 条在首次全量 + 本轮重复中，**每条至少有 3 次独立 SIGSEGV 记录**，
  对照组一直正常。证据 summary：
  [edimax_crash_repeat_summary.jsonl](evidence/2026-12-20-edimax-crash-confirm/edimax_crash_repeat_summary.jsonl)；
  唯一未复现的记录：
  [formPPTPSetup_repeat1_dynamic.json](evidence/2026-12-20-edimax-crash-confirm/formPPTPSetup_repeat1_dynamic.json)。

## 根因 / 栈回溯：尝试了，没拿到

做了两条路径：

1. 把 qemu-mipsel-static 放进 chroot，用 `-g 1234` 起 gdbstub，
   gdb-multiarch 连接后发送同一 1024B 请求。gdb 连接成功并继续执行，
   但目标崩溃时 gdb 只看到 inferior exited，没有停在 SIGSEGV；拿不到栈。
2. 临时把 VM 的 `kernel.core_pattern` 指向 `/tmp/edimax_core.%p`、
   放开 core limit，用相同输入再跑一次。生成的两个 core 是 x86-64 的
   qemu 主进程 core（gdb-multiarch 报 reported architecture i386:x86-64，
   不是 mipsel target core），不能直接得到 webs 的崩溃 PC。之后已恢复
   原 core_pattern，并清理了 core/临时 qemu 文件。
   这次 core 尝试的 runner 输出意外是全部 no-crash / dynamic_unverified，
   和存在 core 文件不一致，说明“崩溃检测”还有时序/分类不稳定问题，不能
   把该次当成新的 clean crash。

因此：**有重复 SIGSEGV 和正常对照组，证据足够称为“已复现的崩溃/DoS 候选”；
但没有崩溃地址/调用栈，不能说已经定位到具体内存破坏代码行或证明可利用性。**

## 结论

- 5 条 crash 链都重复验证过；每条至少有 3 次 SIGSEGV 记录，对照组正常。
- 其中 `formPPTPSetup` 是 3/4 次，不算稳定到 100%；其余是 4/4。
- 可报告为 **“已动态复现的 Web 请求触发进程崩溃（DoS 类）”**，且需要
  admin:1234 凭据；不能写成未认证 RCE。
- 根因栈未取到；还需修好的 gdbstub/目标 core 捕获才能进一步分类到具体
  内存破坏点。
