# 第二台 profile-less 新固件：DIR-825 strict blind（Round 8）

日期：2026-12-28。

## 目标与口径

- 固件：D-Link DIR-825 Rev.B 2.10WWB01（MIPS32 big-endian），
  `sbin/httpd` SHA256 `6e6b2590d291be3c0cadea95e2dd82ee0b28c7e0c9802511bda970f5d97c508f`
- host rootfs：`D:\chatgpt\cross-fw\dlink-dir825\rootfs`
- VM rootfs：每轮从 host tar 重建 clean copy，并从 `dir825-heldout/rootfs`
  补 symlink/dev（例如 v3：`dir825-rootfs-clean-20261228c`，708 modes / 82 links）
- reports：`/home/vboxuser/new-firmware-dir825/reports`（4 个记录）
- flags：`--no-support-profile --no-runtime-profiles --no-auto-hints`
- 没有传 truth；仓库没有 `data/truth-dir825.json`，所以只报 discovery，
  不算 recall/precision

## 迭代结果

| 版本 | repair | dynamic | 说明 |
|---|---|---|---|
| v1 | 3 rounds accepted | 4 records / 0 positive / 194.3s | attempt1 缺 `/usr/sbin/httpd`，attempt2 auth request RemoteDisconnected，attempt3 accepted；无 probe 记录 |
| v2 | 3 rounds accepted | 4 records / 0 positive / 187.9s | probe agent 已识别 `/sbin/httpd`；attempt1 qemu 缺失且记录 probe；attempt3 accepted |
| v3 | 2 rounds accepted | 4 records / 0 positive / 185.8s | qemu auto-install 修复后，attempt1 到 auth failure，attempt2 accepted；runtime_probe 记录在 round1 |

v3 metadata：

- `support_profile_used=false`
- `runtime_profiles_used=0`
- `profile_assisted=false`
- `auto_hints_used=false`
- `hints=0`
- M4 validator：`ok=true / blind_evidence=true / record_count=4 / positive_count=0`

v3 accepted adapter 里同时有 `ensure_dummy_interface br0 192.168.0.1/24` 与
`/sbin/httpd -h /usr/www/`，wait/http 使用 `127.0.0.1`；最终 dynamic host
自动推导为 `127.0.0.1`，4 条 records 全 `dynamic_no_crash`。

## 本轮暴露并修复的通用问题

1. **probe agent 漏识别 `/sbin/httpd`**
   - 原 server 候选只有 `bin/httpd`、`usr/sbin/httpd`、`usr/bin/httpd` 等。
   - 新增 `sbin/httpd`、`usr/local/sbin/httpd`；v2 之前的 DIR-825 失败轮
     现在能生成 `probe-2f15ab6c0e`，候选包含
     `ensure_dummy_interface br0 192.168.0.1/24`、`start_process /sbin/httpd`、
     `wait_port host=192.168.0.1`、`GET /`。
2. **rootfs 完全没有 qemu static 时 auto-install 不生效**
   - v2 attempt1 报 `qemu-*-static missing in rootfs`。
   - `_qemu_args` 以前先要求 rootfs 已有 `qemu-*-static`，才会读 ELF 选/补；
     rootfs 为空时直接 raise。
   - 现在先读目标 ELF 的 endian/arch → 从 host `/usr/bin` 找匹配
     `qemu-<arch>-static` 并复制 → 再选择；v3 不再出现 qemu missing。

## 证据

- `docs/evidence/2026-12-28-dir825-strictblind-v1/`
- `docs/evidence/2026-12-28-dir825-strictblind-v2/`
- `docs/evidence/2026-12-28-dir825-strictblind-v3/`
- `docs/evidence/2026-12-28-m4-evidence-validator/dir825-v{1,2,3}-validate.json`
- `docs/evidence/2026-12-28-runtime-probe/dir825-v1-round{1,2}-offline-probe.json`
- 全量单测：**688 passed / 4 skipped**
  （`runs/unittest-round8-dir825-full.txt`）

## 边界

- 4 records / 0 positive 只说明“自动发现 host、启动服务、accepted、跑到 dynamic
  verdict”这条通用链条能在第二台未见固件上工作；没有 truth，不能报告查全/查准，
  也不能说发现了漏洞。
- DIR-825 的 runtime_probe 仍只是候选，由模型选择；mtd/nvram/cfmd host asset
  donor 的默认发现仍待补。
- Round 8 代码改动不在 case_runner/auto_batch 路径上；最近一次完整 6 case
  回归仍是 Round 7 的 21/22。
