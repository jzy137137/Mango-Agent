# FirmAgent 方向第一段：request reachability + schema oracle

日期：2026-12-28。

## 实现

新增 `mango/dynamic/request_oracle.py`：

- `classify_attempt(attempt, reach)` → verdict：
  - `invalid_input`（优先，如 `_ErrorInvalidInput: Invalid string member value`）
  - `confirmed_crash` / `crash_without_sink` / `crash_unverified`
  - `reached_sink_no_crash`（**唯一** `valid_for_no_crash=True`）
  - `reached_handler_no_sink`
  - `not_reached`
  - `unknown`
- `schema_hints(text)` → invalid-string rejection 给出类型不匹配提示与候选类型
- `typed_variants(value)` → integer/boolean/null/array/object/string 候选

## 测试

- `tests/test_request_oracle.py` 7 个
- 全量 567 passed / 4 skipped

## 仍未做

- 还没接进 dynamic_poc_assist / dynamic_runner 的 verdict 统计
- coverage feedback 还是原来 length-doubling，需要加 schema/type 变异 feedback
- 还没做 required fields / field dependency 的自动抽取
