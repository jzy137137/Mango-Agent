# Adapter `wait_port` 远程执行超时放宽（Round 40）

日期：2026-12-29。

## 背景

AC15 strict v4 中 cfmd 能启动并产生 `/var/cfm_socket`，httpd 日志显示
`webs: Listening for HTTP requests at address 192.168.0.1`，但 adapter 的
`wait_port` 仍在默认 **10 秒** 后超时（`AdapterExecutor` 默认
`timeout=10.0`；`step_wait_port` 未显式给 timeout 时使用它）。这使慢启动
的 cfmd/httpd 固件可能在服务已经监听但探针超时的情况下被误判为失败。

## 改动

- `adapter_executor` CLI 新增 `--timeout`（默认仍为 10s，保持所有既有调用
  行为不变）；
- `new_firmware_pipeline` 的远端 adapter attempt 命令显式传
  `--timeout 30`，把远端 `wait_port` 默认等待放宽到 30s；
- `step_wait_port` 本身仍优先使用 adapter 步骤里的 `timeout` 参数；本次只是
  给远端 pipeline 的默认值留出更合理的慢启动空间。

## 验证

- 更新 `tests/test_new_firmware_pipeline.py` 断言远端命令带 `--timeout 30`；
- 全量测试：`Ran 766 tests / OK (skipped=4)`（设置
  `MANGO_AC20_BINARY`；未设置时 skipped=5）；
- **尚未**在 AC15 上重跑验证该超时是否足以 accepted；AC15 v4 仍按
  Partial 记录，不把此改动当成 AC15 成功。
  - Round 14 已用 v4 最终 adapter 直接验证 30s/60s：仍然失败在 `wait_port`，
    cfmd 反复 segv/reboot；超时放宽不是充分修复。见
    `docs/2026-12-29-AC15-Strict-Wait30-60-Control.md`。
  - Round 16 注入 NVRAM shim + 非空 NVRAM 数据 + `LD_PRELOAD` 后 1.96s
    accepted；这是 runtime-assisted，不是超时修复。见
    `docs/2026-12-30-AC15-NVRAM-Runtime-Assistance.md`。

## 证据

- `docs/evidence/2026-12-29-adapter-wait-port-timeout/full-test.log`
