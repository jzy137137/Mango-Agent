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
