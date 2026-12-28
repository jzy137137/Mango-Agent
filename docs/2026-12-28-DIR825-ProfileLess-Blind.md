# 第二台 profile-less 新固件尝试：DIR-825 strict blind（Round 8）

> **Round 15 update**：在 proc 挂载与登录表单编码线索修复后，DIR-825 v5
> strict profile-less 已 accepted→dynamic，4 records / 1 positive，truth
> tested 4 / tp 1 / recall 0.25。v1-v3 的弱 acceptance 历史结论仍然有效；
> 新结果见 [DIR-825 v5](2026-12-28-DIR825-Proc-Mount-And-Login-Hints.md)。

日期：2026-12-28。

> **Round 9 口径更正**：DIR-825 v1/v2/v3 的 accepted 依赖旧的弱 auto acceptance
>（任意 `http_status 200`）。v3 的 POST `/login.cgi` 实际返回跳回 `login.asp` 的
> 脚本，登录并未成功。`data/truth-dir825.json` 落地后，v1/v2/v3 的 truth 评测均为
> **recall 0/4**；v4 在加固后的 gate 下 `runtime_repair_failed`，未到 dynamic。
> 因此 DIR-825 **不再计为第二台 valid accepted→dynamic 成功**，详见
> [Round 9 更正文档](2026-12-28-DIR825-Truth-And-Acceptance-Correction.md)。

## 目标与口径

- 固件：D-Link DIR-825 Rev.B 2.10WWB01（MIPS32 big-endian），
  `sbin/httpd` SHA256 `6e6b2590d291be3c0cadea95e2dd82ee0b28c7e0c9802511bda970f5d97c508f`
- host rootfs：`D:\chatgpt\cross-fw\dlink-dir825\rootfs`
- VM rootfs：每轮从 host tar 重建 clean copy，并从 `dir825-heldout/rootfs`
  补 symlink/dev（例如 v3：`dir825-rootfs-clean-20261228c`，708 modes / 82 links）
- reports：`/home/vboxuser/new-firmware-dir825/reports`（4 个记录）
- flags：`--no-support-profile --no-runtime-profiles --no-auto-hints`
- Round 8 当时仓库没有 truth 文件，只报了 discovery。Round 9 已从 DIR825
  深挖文档落地 `data/truth-dir825.json`（4 个已知正例函数）；离线评测
  `tested=4 / tp=0 / recall=0.0 / precision=null`（无负例）

## 迭代结果

| 版本 | repair | dynamic | 说明 |
|---|---|---|---|
| v1 | 3 rounds accepted | 4 records / 0 positive / 194.3s | attempt1 缺 `/usr/sbin/httpd`，attempt2 auth request RemoteDisconnected，attempt3 accepted；无 probe 记录 |
| v2 | 3 rounds accepted | 4 records / 0 positive / 187.9s | probe agent 已识别 `/sbin/httpd`；attempt1 qemu 缺失且记录 probe；attempt3 accepted |
| v3 | 2 rounds accepted | 4 records / 0 positive / 185.8s | qemu auto-install 修复后，attempt1 到 auth failure，attempt2 accepted；runtime_probe 记录在 round1 |
| v4 | 3 rounds runtime_repair_failed | 未到 dynamic | 加固 acceptance 后重跑：preflight 缺 `/usr/sbin/httpd` → `/sbin/httpd` SIGSEGV → duplicate adapter；negative |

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
- `docs/evidence/2026-12-28-dir825-strictblind-v4/`
- `docs/evidence/2026-12-28-m4-evidence-validator/dir825-v{1,2,3}-validate.json`
- `docs/evidence/2026-12-28-runtime-probe/dir825-v1-round{1,2}-offline-probe.json`
- 全量单测：**688 passed / 4 skipped**
  （`runs/unittest-round8-dir825-full.txt`）

## 边界

- v1-v3 的 4 records / 0 positive 只说明自动发现 host、启动服务并跑到 dynamic
  verdict；但 truth 评测是 **0/4 recall**，且 v3 的 accepted 是登录失败被弱 gate
  误接受，不能算有效成功。AC20 v8 仍是唯一严格 profile-less 的 valid
  accepted→dynamic 成功。
- DIR-825 的 runtime_probe 仍只是候选，由模型选择；mtd/nvram/cfmd host asset
  donor 的默认发现仍待补。
- Round 8 代码改动不在 case_runner/auto_batch 路径上；最近一次完整 6 case
  回归仍是 Round 7 的 21/22。
