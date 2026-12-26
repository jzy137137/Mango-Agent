# AC20（mipsel）跨固件 auto_loop 实际验证

日期：2026-12-27。

目的：验证 AC15 的自动闭环能否在另一家/另一架构真实固件上复用。

## 输入

- 固件：Tenda AC20，`mipsel`，`/home/vboxuser/ac20-rootfs-test-20261104`
- report：`ac20-cross-20261219/C0001-a0/report.json`，函数 GetParentControlInfo，
  两条 dynamic_queue 链，confirmed endpoint `/goform/GetParentControlInfo`
- 只复制 report.json 到 `/home/vboxuser/ac20-auto-loop/C0001-a0/`

## 同一命令

```bash
python3 -m mango.dynamic.auto_loop /home/vboxuser/ac20-auto-loop/C0001-a0   --rootfs /home/vboxuser/ac20-rootfs-test-20261104 --run-dynamic
```

不传 arch/host/port/bootstrap/dfilter/binary。

## 自动推导 / 跨架构结果

- `support_profiles.match_profile` 按 sha256 匹配新加的 `ac20-httpd` profile
- arch=mipsel、host=192.168.0.1、port=80、bootstrap=/main.html
- AC20 rootfs 有 `bin/cfmd` 但**没有** `/lib/libnvram_shim.so`：
  - 第一次跑 auto_loop 贸然起 cfmd -> rc=255
  - 修复：只有 `cfmd` **且** nvram shim preload 存在才自动起；否则记录
    `cfmd_skipped_no_preload`，不携带 AC15 的 QEMU_SET_ENV
- dfilter 没有 profile 预设，使用新的 `infer_dfilter(readelf)` 从可执行 LOAD 段推导：
  `0x400000..0x4e11f3`
- 结果：
  - bootstrap `/main.html` cookie=no（与旧 AC20 文档一致）
  - GetParentControlInfo 两条链：64/200/512 no-crash，**1024B → crash SIGSEGV**
  - `dynamic_verdicts`: dynamic_crash=2
  - final status=positive

## 意义

同一个 auto_loop 在 AC15（armel、有 cfmd/nvram shim）和 AC20（mipsel、无 shim）
都能从 report-only 跑到真实 crash。已验证 framework 可跨架构/跨环境配置。

## 证据

`docs/evidence/2026-12-27-ac20-autoloop/auto-loop.json`
