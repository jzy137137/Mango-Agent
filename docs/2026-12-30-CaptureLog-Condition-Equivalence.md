# fwmap 条件等价性：`capture_log` 进入 canonical（Round 36）

日期：2026-12-30。Round 32 之后，`run_conditions` 已记录 init probe 参数和
SSH wrapper timeout，但 `capture_log` 仍只是 `ServiceSession` 的内部能力：
`run_queue`、new-firmware runner/pipeline 都没有把它作为独立配置暴露，
canonical 也没有相应字段。本轮闭合这个条件缺口。

## 1. 实现

### `dynamic_runner.run_queue`

- 新增可选参数 `capture_log: str | Path | None = None`；
- 只有非空时才把 `capture_log` 放进 `ServiceSession` 的 `session_kwargs`，
  因此缺省调用和现有 FakeSession 都不受影响；
- 该值会保留在 `session_kwargs` 中，crash 后重启服务时继续复用。

### `new_firmware_runner`

- `run_new_firmware`、`run_new_firmware_with_repair`、
  `run_new_firmware_live` 新增 `capture_log=None`；
- 非空时通过 `dynamic_kwargs["capture_log"]` 透传给 dynamic runner；
- 三个入口都把它传给 `_with_run_conditions`，最终写入
  `run_conditions.canonical.dynamic.capture_log_enabled` 和
  `capture_log_path`；
- CLI 新增 `--capture-log`，三种 runner 模式（普通、staged、assume-live）
  都接受该参数。

### `new_firmware_pipeline`

- `run_local_pipeline` 新增 `capture_log=None`，透传给
  `run_new_firmware_with_repair`；
- `_remote_dynamic` 新增 `capture_log=None`，SSH 模式把它作为
  `--capture-log <path>` 传给远端 `new_firmware_runner`；
- `run_ssh_pipeline` 新增 `capture_log=None`，并把实际值写回最终
  `run_conditions.canonical.dynamic.{capture_log_enabled,capture_log_path}`；
- pipeline CLI 新增 `--capture-log`；SSH 模式下该路径是**执行主机（远端）**
  的路径，不是本机路径。

### `auto_loop`

- auto-loop CLI 新增 `--capture-log`，非空时写入 dynamic runner 的
  `dynamic_kwargs`；直接调用 `run_for_folder` 的调用方本就可以通过
  `dynamic_kwargs` 传入该值。

### `run_conditions`

- `build_conditions` 新增 `capture_log=None`；
- canonical 新增：

```text
dynamic.capture_log_enabled : bool
dynamic.capture_log_path    : string | null
```

- `_missing_fields` 把 `capture_log_enabled` 作为必需字段；若
  `capture_log_enabled=true` 但路径缺失，再报告
  `dynamic.capture_log_path`；
- legacy/旧 canonical 没有这两个字段时保持 unknown，不把缺失误判为
  “未开启日志”；
- `from_result` 保留 legacy 的 `None`，不会从旧结果猜出 `false`。

## 2. 测试

新增 3 个测试，测试基线 894 → **897**：

- `test_capture_log_setting_changes_conditions_digest`：开启/关闭及路径变化
  产生不同 digest，比较结果为 `conditions_differ`；
- `test_missing_or_pathless_capture_log_is_unknown_conditions`：
  legacy 缺字段、开启但缺 path 都报告 missing/unknown；
- `test_capture_log_is_forwarded_to_service_session`：`run_queue` 确实把
  `capture_log` 传进 ServiceSession。

另外扩展现有 runner/pipeline 测试：

- repair runner 和 live runner 验证 `dynamic_kwargs["capture_log"]` 及
  canonical 两个字段；
- local pipeline 验证透传给 runner；
- SSH pipeline 验证远端命令包含 `--capture-log`，最终 canonical 使用实际值；
- pipeline CLI 的 local/SSH 模式都验证 `--capture-log` 参数解析与透传。

- Windows 全量：`Ran 897 tests / OK (skipped=8)`；
- VM 全量：`Ran 897 tests / OK (skipped=2)`；
- 日志：
  `docs/evidence/2026-12-30-ten-hour-sprint/windows-full-tests-round36.log`、
  `.../vm-full-tests-round36.log`

## 3. 口径与限制

- `capture_log` 只是服务 stdout/stderr 的宿主机捕获路径，不改变固件判定、
  crash 确认或 success gate；本轮没有新的固件安全结论；
- SSH 模式中路径属于远端执行主机；本地路径与远端路径会如实产生条件差异；
- legacy 结果不会自动补全，仍需重新运行才可获得 same_verified；
- `wrapper_timeout` 仍是 SSH-only 字段，local 与 SSH 比较会如实报告差异；
- init probe 参数与 `capture_log` 现在都已进入 canonical；不再有已知的
  独立动态 runner 日志配置缺口。

## 4. 证据

- 条件测试与实现：
  `mango/dynamic/run_conditions.py`
- runner/pipeline：
  `mango/dynamic/new_firmware_runner.py`、
  `mango/dynamic/new_firmware_pipeline.py`
- 动态会话：
  `mango/dynamic/dynamic_runner.py`
