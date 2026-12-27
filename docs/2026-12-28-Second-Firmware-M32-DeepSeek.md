# 第二固件验证：D-Link M32 A1 1.11B02（DeepSeek，全程在线）

日期：2026-12-28。性质：**已知现成固件泛化验证，不是 heldout / blind**。此前旧链路 M32 report-backed 记录为 2/2；本次是新闭环 fresh run。

## 结果

- 输入：`D:/chatgpt/cross-fw/dlink-m32/rootfs`（本地 deepseek Stage1/Composer 使用），VM rootfs `/home/vboxuser/cross-fw/dlink-m32/rootfs`，reports `/home/vboxuser/m32-auto-batch/reports`
- 全程用 DeepSeek（`config.hybrid-deepseek.json` + DPAPI key），本地 Qwen 已停
- **Stage1**：`facts_extracted`，1.9s，service_script `usr/etc/rcS`
- **AdapterComposer**：`adapter_proposed`，5 actions
- **AutoRepairLoop（online DeepSeek）**：
  - r12 首轮 8 rounds / 7 calls：从 preflight 推到 httpd 能起，最后卡在 `reach_authenticated_request`（GET / auth admin → 501），budget_exhausted
  - r13（从 final adapter + 追加 DHMAPI 认证 hint 后）：attempt1 仍失败，attempt2 accepted；**rounds=2, calls=1**
  - acceptance：`http_status 200`（沿用旧 M32 成功 adapter 的 acceptance）
- **accepted adapter → new_firmware_runner**：
  - 第一次重跑 `step_failed install_qemu_aarch64`：`Text file busy qemu-aarch64-static`（残留 csmanuds 仍在用 qemu）
  - kill 残留 qemu-aarch64 进程并清陈旧 `/tmp/csman/s` 后重跑：adapter accepted → auto_loop/auto_endpoint
  - **stage=dynamic_done，records=2，positive=1，elapsed=18.6s**
  - `sub_417280`：positive（dynamic_confirmed=1）
  - `sub_419930`：no_positive（dynamic_no_crash=1）
  - **没有传 truth → 只报发现，不计 recall**
  - 与旧 case baseline 2/2 的差异留作 truth evaluation 后续确认，不声称 precision/recall

## 证据

- docs/evidence/2026-12-28-m32-deepseek-stage1-compose/{discover-result.json,discover.log}
- docs/evidence/2026-12-28-m32-deepseek-repair-r13/{repair-result.json,repair.log,ledger.json,accepted-adapter.json,repair-result-r12.json,repair-r12.log}
- docs/evidence/2026-12-28-m32-deepseek-e2e/{result.json,run.log}
