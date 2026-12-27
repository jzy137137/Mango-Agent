# FirmAgent 方向：differential coverage input dependency

日期：2026-12-27。

## 解决什么

FirmAgent 用 fuzzing 识别 input-related code points（taint source）。当前 Mango 没有
完整数据流 taint，但有 coverage feedback 的 differential PC 结果，因此先加入一层
**input-sensitive path signal**：

`dynamic_coverage_feedback.input_dependency_signal(chain)`：

- 排除 base coverage step（base 的 PC 全是 new）
- 统计 length/schema/guard field mutation 中非 error 的 new_pcs
- 输出 `input_dependency`:
  - `input_dependent`
  - `new_pcs_observed`
  - `max_new_pcs`
  - method=`differential-coverage-proxy`
  - limitation="coverage delta suggests input-sensitive code; not taint proof"
- document 增加 `input_dependent_chains`

## 真实 evidence 验证

- AC15 formSetCfm chain 3/4：new_pcs=41 → input_dependent=True
- AC20 C0002 chain 2/3：new_pcs=6 → input_dependent=True

## 测试

- dynamic_coverage_feedback tests 针对 negative/positive 两种情况断言
- 全量 604 passed / 4 skipped
