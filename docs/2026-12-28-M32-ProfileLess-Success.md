# M32 strict profile-less 成功（Round 12）

> **Round 14 update**：加入相对 marker + rootfs marker 搜索后，M32 v10
> strict profile-less 已达到 2/2 positive、truth tested 2/2（recall 1.0）。
> 本文保留 Round 12 v7 的 accepted→dynamic 证据；最新结果见
> [M32 truth recall 与 marker search](2026-12-28-M32-Truth-Recall-And-Marker-Search.md)。

日期：2026-12-28。

> **2026-12-29 动态审计说明**：本页 M32 运行的 auto-loop
> `environment.profile=null`（最近 strict v1 的 2 个 auto-loop 也是 null），
> 但结果文件早于新增的动态 profile 审计字段。严格标签需用当前代码重跑并
> 输出 `dynamic_profile=null` / `dynamic_support_profile_enabled=false` 后才
> 能恢复。见 `docs/2026-12-29-Strict-Profile-Audit-Correction.md`。

> **Round 13 update**：已在当前 repo 代码（显式 DHMAPI Login detection +
> dhmapi_without_login/API-AUTH 支持）上用 clean rootfs 复现 v8，同样
> strict profile-less accepted→dynamic_done（2 records / 1 positive / 47.0s）。
> 见 [v8 reproducibility](2026-12-28-M32-Reproducibility-And-DHMAPI-PreRequests.md)。

## 结果

- 固件：D-Link M32 A1 1.11B02，`usr/bin/httpd` SHA256
  `da9265da6dcc9f50b76d0a6d9ba578f260427c3f162cbd1abadf354a8a467bd8`
- host rootfs：`D:\chatgpt\cross-fw\dlink-m32\rootfs`
- VM clean rootfs：host tar + sudo 复制 modes/symlinks/dev
  （3696 modes / 827 symlinks；`bin/sh -> /bin/zsh`、httpd hash 已校验）
- reports：`/home/vboxuser/m32-auto-batch/reports`（2 个 report）
- flags：`--no-support-profile --no-runtime-profiles --no-auto-hints`
- **stage=`dynamic_done`，2 records / 1 positive / 46.5s**
- metadata：
  `profile_assisted=false / support_profile_used=false /
  runtime_profiles_used=0 / auto_hints_used=false / hints=0`
- M4 validator：`ok=true / blind_evidence=true`

## repair / probe adoption

attempt1 的 adapter 只有 `/usr/bin/httpd` 启动，失败于 `start_httpd_service`
（returncode 255，output 为空）。

本轮新增的 probe adoption 反馈生效：

- blocker fallback 把空 output 的 step failure 转成 `unclassified` blocker；
- runtime probe 触发，生成 M32 的 13 步候选；
- probe adoption diff 把当前 adapter 缺失的 critical steps 显式标出：
  - `write_text /dev/mtd3`
  - `start_process /usr/sbin/csmanuds -p /var/run/csman.pid`
  - `wait_path /tmp/csman/s`
  - `ensure_dummy_interface br0 192.168.123.254/24`
  - `patch_file /usr/bin/httpd @ offset 141952 (hex 00088052c0035fd6)`
  - `wait_port host=192.168.123.254 port=80`
- attempt2 模型采纳了这些步骤（prepare_httpd_runtime_dependencies/
  patch_httpd_wireless_router_mode/start_httpd_service/wait_for_http_port/
  reach_authenticated_request），attempt2 **accepted**。
- dynamic host 自动为 `192.168.123.254`。

accepted adapter 的 HTTP action 使用 DHMAPI Login
（`path=/DHMAPI/`、`API-ACTION: Login`、`dhmapi_without_login: Login`），
acceptance 是 `http_last_status 200`。

## truth 评测（事后离线）

对 `data/truth-m32.json`：

- `positive_truth=3`（sub_417280、sub_419930、scenario-only sub_423160）
- `tested_truth=2`
- `tp=1`（sub_417280 dynamic_confirmed）
- `fn=1`（sub_419930 dynamic_no_crash）
- **`recall=0.5`（1/2 tested）**
- `precision=null`（无负例 truth）
- `truth_untested`：sub_423160（scenario-only，不在本次 report 队列）

运行本身没有传 truth；这是事后离线评测。没有把 1 个 positive 当成 recall 声明。

## 代码改动

`repair_loop.py` 新增：

- `probe_adoption_gaps(probe_steps, adapter)`：比较 probe 的 structural critical
  steps（interface/dependency/device/patch/wait_port/wait_path）与当前 adapter，
  返回缺失步骤；`copy_tree`/`http_request` 候选不强制。
- repair prompt 的 `runtime_probe` 增加 `missing_critical_steps` 和
  PROBE ADOPTION 指令；
- trace 保存 full `runtime_probe` + missing_steps，repair_history 保存
  `missing_critical` 数量。

## 验证

- full suite：**696 passed / 4 skipped**
  （`runs/unittest-round12-m32-full.txt`）
- **6 case** 最近一次完整回归仍是 Round 10 的 **21/22**；Round 12 改动只在
  repair_loop/new-firmware 路径，不在 case_runner 路径上。
- 证据：
  - `docs/evidence/2026-12-28-m32-strictblind-v7/`
  - `docs/evidence/2026-12-28-m4-evidence-validator/m32-v7-validate.json`
  - `docs/evidence/2026-12-28-m4-evidence-validator/m32-v7-truth.json`

## 结论

M32 在严格 profile-less 条件下 accepted→dynamic，并且模型在 probe 缺失步骤
反馈后补齐了固件专属启动/认证前置条件。这验证了“模型提案 + deterministic
probe diff + 强验收/dynamic/truth”的路线可行，但仍有 1/2 的 truth 漏报
（sub_419930）；下一步继续针对该函数的 endpoint/auth 前置修复，并扩大 unseen
固件验证。
