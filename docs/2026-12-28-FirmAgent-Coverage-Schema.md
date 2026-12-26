# FirmAgent 方向：schema-aware coverage mutation

日期：2026-12-28。

## 改动

`dynamic_coverage_feedback.run_for_folder()`：

- 先读 chain rows 的 response，调用 `schema_hints()`
- 若发现 `_ErrorInvalidInput: Invalid string member value`：
  - 在 length doubling 之前先跑 `typed_variants(value)`：
    - integer: 0 / 1 / -1 / 2147483647
    - boolean: True / False
    - null
    - array []
    - object {}
    - empty string / 原 string
  - 每个候选都走 `dynamic_coverage.collect_for_request`
  - 记录 `doc["schema_hint"]`、`doc["schema_mutations"]`
  - 任一 type variant crash → chain `positive=True` 并停止
- 没有 schema hint 时，原有 length doubling 行为不变

## 测试

- `tests/test_dynamic_coverage_feedback.py` 新增 schema mutation test（integer 0 触发 crash）
- 全量 569 passed / 4 skipped


## guard required fields / 字段依赖

- `dynamic_coverage_feedback.run_for_folder()` 读 `report.json`
- 用现有 `guard_fields.field_candidates()` 抽 guard 依赖（例如
  `funcname=save_list_data`、`strlen(funcpara2)>4`）
- 对每个额外字段组合，用 `dynamic_poc_assist.build_candidate_request()` 重组请求，
  再跑 `dynamic_coverage.collect_for_request`
- 结果记入 `field_mutations`；任一候选 crash → chain positive
- 无 report 或没有额外字段时，原流程不变
- 全量 570 passed / 4 skipped
