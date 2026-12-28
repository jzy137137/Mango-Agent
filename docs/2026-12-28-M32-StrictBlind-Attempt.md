# M32 strict profile-less 尝试（Round 11）

日期：2026-12-28。

> **Round 12 update**：在加入 probe adoption missing-step feedback 后，M32 v7
> 已 strict profile-less **accepted→dynamic_done**（2 records / 1 positive；
> truth 1/2 tested）。本文保留 Round 11 的 v6 failure 作为迭代证据；新结果见
> [M32 profile-less success](2026-12-28-M32-ProfileLess-Success.md)。

## 目标

在保持 AC20 strict-blind 成功的同时，用另一台有 truth 的新固件 M32 检验：

- 不使用 support profile / runtime profile / auto hints；
- 模型 + deterministic runtime probe 能否自行补齐 M32 固件专属启动前置条件。

## 输入与口径

- 固件：D-Link M32 A1 1.11B02，`usr/bin/httpd` SHA256
  `da9265da6dcc9f50b76d0a6d9ba578f260427c3f162cbd1abadf354a8a467bd8`
- host rootfs：`D:\chatgpt\cross-fw\dlink-m32\rootfs`
- VM clean rootfs：由 host tar 重建，并从旧 rootfs 以 sudo 精确复制
  modes/symlinks/dev（3696 modes / 827 symlinks）
- reports：`/home/vboxuser/m32-auto-batch/reports`（2 个 report：sub_417280、
  sub_419930；truth 还有 scenario-only sub_423160）
- flags：`--no-support-profile --no-runtime-profiles --no-auto-hints`

## 无效准备运行（不计结果）

Round 11 中前几次 M32 尝试是环境问题，不是固件/模型结果：

- `arm64` 而不是仓库约定的 `aarch64`；
- host rootfs tar 被截断（gzip EOF）；
- 旧 rootfs 权限导致 symlink/mode 复制脚本中途失败；
- `rm -rf` 未用 sudo，旧 `/dev` 节点没删掉。

只有 **v6** 在完整校验 rootfs 后才算有效；这些无效运行没有进入 `truth` 或
recall 口径。

## v6 有效结果：失败

- 2 个 report，**没有到达 dynamic**；
- stage：`runtime_repair_failed`；
- repair：`duplicate_adapter`，3 rounds；
- 无 `dynamic_done`、无 dynamic 记录，因此不计算 recall。

### 模型实际做了什么

attempt1 的 adapter 只启动 `/usr/bin/httpd`（returncode 255，output 为空），
缺少 M32 必需的 `csmanuds`/socket 前置。

修复 blocker fallback 后，runtime probe 触发并给出 13 个候选步骤，其中包括：

- `mkdir /tmp/usb`、`/tmp/csman`、`wait_path /tmp/csman/s`
- `write_text /dev/mtd3`
- `start_process /usr/sbin/csmanuds -p /var/run/csman.pid`
- `ensure_dummy_interface br0 192.168.123.254/24`
- `patch_file /usr/bin/httpd @ offset 141952`
- `start_process /usr/bin/httpd`
- `wait_port 192.168.123.254:80`
- DHMAPI Login/GetAdministrationSettings 请求

attempt2 模型采纳了部分候选（创建目录、mtd3、csmanuds、wait `/tmp/csman/s`），
但仍然：

- 使用 `127.0.0.1` 而不是 probe 的 `192.168.123.254`；
- 没有应用 mode patch；
- 没有使用 DHMAPI Login/受保护请求；
- 用 `/bin/sh -c "killall -9 httpd; httpd &"` 启动并等待
  `/var/run/httpd.pid`，wait_path 超时；
- 后续 GET 返回 HTTP 501 Not Implemented；
- 模型下一轮输出未改变 adapter，触发 `duplicate_adapter` 停止。

这说明模型**能部分使用** runtime probe，但并没有稳定遵循固件专属候选；
当前门禁正确地拒绝了它，没有把 M32 当成 accepted。

## 本轮代码修复

`mango/dynamic/runtime_blockers.py` 的 step_failed fallback 之前只看
`last.error` / warnings；M32 的失败结果 output 为空但 returncode=255，
导致：

- blocker 列表为空；
- `runtime_probe_for_failure` 不运行；
- repair prompt 没有 M32 前置候选。

现在 fallback 会读取 `last.result` 的 stderr/output/error，或 generate
`step failed: returncode=<n>`，仍然没有信息时生成
`step failed with no output`，从而生成 `unclassified` blocker。新增单测
`test_empty_output_step_failure_still_produces_blocker`。

## 证据与验证

- 证据：`docs/evidence/2026-12-28-m32-strictblind-v6/`
  - `result.json`、`repair.json`、`staged.json`、`proposed-adapter.json`
  - `runtime_probe_candidate.json`（从 trace 抽出的 13 步 probe）
- full suite：**694 passed / 4 skipped**
  （`runs/unittest-round11-m32-full.txt`）
- 6 case 最近一次完整回归仍是 Round 10 的 **21/22**；本轮 blocker fallback
  不在 case_runner 路径上，未重跑 6 case。

## 与“模型承担固件专属部分”的关系

这次证据回答了一个关键问题：

- **可以**让模型生成固件专属启动/认证步骤，并且 probe candidate 能有效进入
  repair prompt；
- 但模型当前不会可靠地采用全部关键候选（host、mode patch、DHMAPI），
  所以不能只靠“模型自由发挥”保证正确性；
- 当前最强保障仍然是：probe 证据 + 强 acceptance + 失败即拒绝。

下一步可继续做：

1. 把 probe 的“必须应用的最小候选集”做得更显式（例如给出结构化的
   `service_critical`/required-step diff），让模型更容易逐项采纳；
2. 对必须应用的步骤做确定性预检/后检，而不是只靠模型复制；
3. 在模型失败时保留清楚的 failure signature，下一轮继续针对 M32 修复；
4. 只有真正到达 dynamic 后才对 M32 truth（2 个 report functions）计算 recall。
