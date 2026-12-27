# mutation knowledge 真正驱动执行顺序

日期：2026-12-27。

## 改动

`dynamic_coverage_feedback.run_for_folder` 重构：

- field_guard / schema / length 三个 mutation 阶段改为 inner stage helpers
- 对每个 chain 按 `doc["strategy_order"]` 依次执行
  - `strategy_order` 来自 `mutation_knowledge.strategy_order(signature, knowledge)`
  - 成功率高/成功次数多的策略先执行
- 任一阶段 crash 立即停止后续阶段（positive）
- 默认（无 knowledge）仍是 `field_guard -> schema -> length`，旧行为不变

## 测试

新增 `test_knowledge_order_runs_schema_before_field`：

- knowledge 记录 schema 成功
- schema 阶段先执行，fake collect 第 2 次返回 crash
- 结果：chain.strategy_order[0] == "schema"、positive=True、
  schema_mutations 存在、field_mutations 不存在

全量 613 passed / 4 skipped。
