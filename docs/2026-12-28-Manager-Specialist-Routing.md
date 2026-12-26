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
