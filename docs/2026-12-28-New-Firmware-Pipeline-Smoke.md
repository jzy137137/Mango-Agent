# 新固件产品入口实跑 smoke：M32 success

日期：2026-12-28。入口：`python -m mango.dynamic.new_firmware_pipeline`（SSH 模式）。

## 结果（v5）

- 固件：D-Link M32 A1 1.11B02（已知现成固件）
- `--config runs/config.pipeline.deepseek.2400.json`（composer max tokens 2400）
- `--acceptance-file`：`http_status 200`
- `--hints-file`：11 条（r12 startup hints 7 + r13 DHMAPI auth hints 4）
- Stage1: facts_extracted
- Composer: adapter_proposed（5 actions）
- AutoRepairLoop: **accepted，rounds=3，calls=2，15,649 total tokens**
- accepted 后 **不重跑 adapter**：直接对 live service 跑 `new_firmware_runner --assume-live` → auto_loop
- **dynamic_done: 2 records / 1 positive / 15.3s**
  - sub_417280 positive
  - sub_419930 no_positive
- 无 truth，不计算 recall。
- Evidence: `docs/evidence/2026-12-28-new-firmware-pipeline-smoke-m32/`

## 真实 smoke 暴露并修掉的 bug

1. `SSHRemote.run` 用 text=True 时 Windows 把 LF 转 CRLF → 远端出现 `sleep 1\r` / `true\r`；
   改为 bytes stdin UTF-8。
2. `_cleanup_remote` 用 `"sleep 1\n".join(...)` 缺换行 → 出现 `truesleep`；改 `"\n".join(...)`，
   并把清理后的等待加到 3s。
3. accepted 后再跑 accepted adapter 会重新 `copy_host_file` 覆盖运行中的 qemu-aarch64-static →
   `Text file busy`。正确做法是直接使用 accepted attempt 留下的 live service：
   新增 `new_firmware_runner.run_new_firmware_live` + CLI `--assume-live`；
   SSH pipeline 不再在 accepted 后 cleanup/重启，而是 `--assume-live` 跑 auto_loop。
4. `outdir` 相同会复用旧 `repair-ledger.json`，预算会被历史耗尽 → smoke 必须用新 outdir；
   文档会提醒用户 fresh outdir（后续可加 `--fresh-ledger`）。

## 说明

- 这次仍是人工提供 acceptance/hints；下一任务是把它们自动化。
- v1–v4 的失败都是真实 bug（SSH CRLF、join、qemu busy、模型截断/波动），保留在 runs/ 日志中；
  成功 v5 的 evidence 已归档。

## 自动化 v7（完全不传 acceptance/hints 文件）

- 命令不带 --acceptance-file / --hints-file
- 日志：`auto hints: 10 from docs/evidence/2026-12-28-new-firmware-pipeline-smoke-m32/accepted-adapter.json`
- `auto acceptance: http_status 200`（由 composer adapter 的 http_request 推导）
- attempt1 preflight_failed → attempt2 accepted → live dynamic_done
- `dynamic_done`：2 records / 1 positive，无 truth→不报 recall
- evidence：`docs/evidence/2026-12-28-new-firmware-pipeline-m32-v7/`
