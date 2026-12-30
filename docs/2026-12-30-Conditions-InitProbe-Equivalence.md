# fwmap 条件等价性：init probe 配置进入 canonical conditions

日期：2026-12-30。此前 `run_conditions` 的 canonical 条件只记录
`inputs.init_runtime_probe_enabled`，没有记录 init probe 的 timeout、settle、
max_commands 和 wait_timeout。这样两次除 probe 参数外完全相同的运行会被当作
同条件，违背 fwmap 式“条件等价才可比较”的原则。

## 改动

- `mango.dynamic.run_conditions` 新增 `init_probe` canonical 段：
  - `timeout`（默认 8.0）、`settle`（默认 2.0）、`max_commands`（默认 8）、
    `wait_timeout`（默认 20.0）；
  - 默认值镜像 `AutoRepairLoop` / `run_with_snapshot` 当前参数；
  - `missing_fields` 对任一缺失字段报告 `init_probe.<key>`；
  - legacy result 没有该段时保持 missing/unknown，不伪造相同；
- `new_firmware_runner.run_new_firmware_with_repair` 接受并透传四个参数到
  `AutoRepairLoop`，同时在 `run_conditions` 记录实际使用的值；
- `new_firmware_pipeline.run_local_pipeline` 接受并透传四个参数；
- `new_firmware_runner` CLI 新增：
  - `--init-probe-timeout`
  - `--init-probe-settle`
  - `--init-probe-max-commands`
  - `--init-probe-wait-timeout`
- `new_firmware_pipeline` CLI 本地与 SSH 模式都支持四个参数；SSH 额外把这
  四个值写入最终 `run_conditions.canonical.init_probe`，`--init-probe-timeout`
  作为 remote `init_runtime --timeout`，外层 wrapper timeout 保留 180s 并
  作为 SSH canonical 的 `init_probe.wrapper_timeout` 记录；
- 未改动动态 verdict、6 case、ASUS/AC15 结果；这是条件可比性修复，不是漏洞
  结果。

## 测试

- 新增 `test_init_probe_settings_change_conditions_digest`：
  不同 settle/max_commands/wait_timeout 必须得到不同 digest，且被报告为
  `conditions_differ`；
- 新增 `test_missing_init_probe_setting_is_unknown_conditions`：
  显式缺失值必须进入 `missing`，比较结果为 `unknown_conditions`；
- runner 测试验证四个自定义参数同时进入 `AutoRepairLoop` 和
  `run_conditions.canonical.init_probe`；
- pipeline 测试验证自定义参数透传到 `run_new_firmware_with_repair`；
- pipeline CLI 测试验证本地/SSH 模式透传四个值，SSH 结果 canonical 被覆盖为
  实际值；remote init probe 测试验证 `--timeout/--settle/--max-commands` 透传；
- 当前测试基线（Round 37）：Windows `Ran 900 tests / OK (skipped=8)`；VM
  `Ran 900 tests / OK (skipped=2)`；
  - `docs/evidence/2026-12-30-ten-hour-sprint/windows-full-tests-round37.log`
  - `docs/evidence/2026-12-30-ten-hour-sprint/vm-full-tests-round37.log`

## 仍有限制

- SSH 的 `init_probe.wrapper_timeout` 是 SSH-only 可选字段；local 条件没有该
  字段，因此 local 与 SSH 条件比较时会报告差异；
- `capture_log` 已在 Round 36 作为独立配置贯通 `run_queue`、
  runner/pipeline（local/SSH），并加入 canonical 的
  `dynamic.capture_log_enabled` / `dynamic.capture_log_path`；详见
  `docs/2026-12-30-CaptureLog-Condition-Equivalence.md`；
- 条件等价性修复不会使旧结果自动补全：legacy canonical 缺 `init_probe` 时会
  诚实报告 unknown，需要用新代码重跑后才可做到 same_verified。
