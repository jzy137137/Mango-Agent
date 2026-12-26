# FirmCure A.R.I 第一段：只读 Manager → 专家路由

日期：2026-12-28。

## 实现

新增 `mango/dynamic/analyst_roles.py`：

- `SPECIALISTS`：
  - FileExpert: missing_path / path_type_conflict / permission_denied / no_space
  - EnvironmentExpert: executable_missing
  - NetworkExpert: waiting_port / port_in_use
  - ProcessExpert: blocked_process
  - RequestSchemaExpert: invalid_input
  - GenericExpert: unclassified
- `diagnose_fault(result)`（只读）返回：
  - `specialist`
  - `fault_types`
  - `blockers`
  - `signature`（16 hex sha256）

接入：
- `deepseek_analyst.compact_result()` → `diagnosis`
- `repair_loop.build_repair_messages()` 的 user payload → `diagnosis`
- 测试：`tests/test_analyst_roles.py` 5 个
- 全量 575 passed / 4 skipped


## Round 10：specialist guidance

- `analyst_roles.SPECIALIST_GUIDANCE` 为每个 specialist 加定向修复提示
  （File/Environment/Network/Process/RequestSchema/Generic）
- `diagnose_fault()` 返回的 `diagnosis` 中带 `guidance`，会随 compact result / repair prompt 进入模型
- DIR-816L smoke：accepted（4 calls / 12,190）
- 全量 577 passed / 4 skipped
