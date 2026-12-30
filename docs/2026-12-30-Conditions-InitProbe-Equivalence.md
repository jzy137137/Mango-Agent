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
- `new_firmware_pipeline` CLI 本地模式新增同样四个参数；`--ssh-target` 模式若
  传入这些参数会显式报错（不静默忽略）；SSH pipeline 内部透传仍待实现；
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
- pipeline CLI 测试验证本地模式透传四个值，以及 SSH 模式对自定义参数显式
  `SystemExit(2)`；
- 最终测试：Windows `Ran 884 tests / OK (skipped=8)`；VM
  `Ran 884 tests / OK (skipped=2)`；
  - `docs/evidence/2026-12-30-ten-hour-sprint/windows-full-tests-round29.log`
  - `docs/evidence/2026-12-30-ten-hour-sprint/vm-full-tests-round29.log`

## 仍有限制

- SSH `run_ssh_pipeline` 内部仍未透传四个参数，仍使用默认 probe 参数；带
  `--ssh-target` 的自定义 CLI 参数已显式拒绝，但目前无法在 SSH 模式改变这些
  条件；
- `capture_log` 在 `AutoRepairLoop` / `InitRuntimeRunner` 当前不是独立可配置
  参数，因此没有伪造成一个可比较字段；后续若增加日志捕获配置，应同时加入
  canonical 与 `missing_fields`；
- 条件等价性修复不会使旧结果自动补全：legacy canonical 缺 `init_probe` 时会
  诚实报告 unknown，需要用新代码重跑后才可做到 same_verified。
