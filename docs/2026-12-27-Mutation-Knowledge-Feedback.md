# failure-signature -> mutation strategy knowledge

日期：2026-12-27。

## 新增

`mango/dynamic/mutation_knowledge.py`：

- `mutation_signature(result)`：verdict + sink_category + sink + source_api 的稳定 JSON
- `strategy_order(signature, knowledge)`：按 RepairKnowledge 中
  `<signature>::<strategy>` 的 success rate / success count 排名
- `attempted_strategies(chain)` / `winning_strategy(chain)`
- `record_feedback(knowledge, coverage_doc)`：写 attempts/successes

## 接入

- `dynamic_coverage_feedback.run_for_folder(..., knowledge=obj)`：
  - chain doc 增加 `failure_signature`、`strategy_order`
- `auto_loop --mutation-knowledge <json>`：
  - 载入 RepairKnowledge，传给 coverage feedback
  - coverage 完成后 `record_feedback` 并 `save()`
- `auto_batch --mutation-knowledge <json>` 同样转发给每个 auto_loop

## 限制

本轮 strategy_order 已持久化并写入 chain doc，但 coverage feedback 的实际执行块
仍按固定 field_guard -> schema -> length 顺序，下一轮会按 strategy_order 真正重排
三个 mutation 阶段。故现在只是“统计 + ranking 已接上”，还没改变 recall。


## 后续（Round 8 已接入实际执行顺序）

上面的限制已解决：strategy_order 现在实际控制 field_guard/schema/length 三个阶段执行顺序，见
`2026-12-27-Mutation-Knowledge-Order-Execution.md`。
