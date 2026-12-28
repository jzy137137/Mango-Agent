# FirmCure 改动后 6 case 回归（完成）

日期：2026-12-28。对应代码：fccd22b（minimal startup plan）、9030a22（repair dedup/change tracking）。
证据：`docs/evidence/2026-12-28-six-case-regression-firmcure/`。

| case | 实测/truth | 漏报 | 耗时 |
|---|---:|---|---:|
| DIR-615 C2 | 2/2 | — | 15.4s |
| R32 | 3/3 | — | 19.5s |
| M60 | 3/3 | — | 10.0s |
| DIR-816L | 5/6 | sub_40f700（同旧 baseline） | 80.9s |
| Edimax | 6/6 | — | 554.3s |
| M32 | 2/2 | — | 3.0s |

合计 **21/22 = 95.5%**，与旧 baseline 一致。

## 重启后的环境坑（已解决）

- VM 重置后第一次跑，R32/M32 都报 `M32 csmanuds socket did not appear`：`/proc/sys/fs/binfmt_misc`
  没有 qemu-aarch64 注册（reset 清除）。执行 `sudo update-binfmts --enable qemu-aarch64` 后，
  R32 3/3、M32 2/2 立即恢复。**case_runner 的 VM 前置：每次重启后确认 aarch64 binfmt 注册。**
- 另一次 before-reset 尝试中 DIR816L boot 失败、Edimax 900s timeout（VM 过载）；reset 后
  DIR816L 5/6 (80.9s)、Edimax 6/6 (554.3s) 正常，确认是运行态而非代码回归。
- 详见 `FirmCure-SixCase-Rerun-Blocked.md`（保留之前未完成记录）。

## 验证

- 6 case 全量完成且与旧 baseline 一致。
- 全量单测：649 passed / 4 skipped（9030a22 后）。
- 自动闭环 smoke：M32 v9 2 records / 1 positive（fccd22b）。
