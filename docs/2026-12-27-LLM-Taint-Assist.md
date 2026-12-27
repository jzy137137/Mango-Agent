# 专用 LLM context-aware taint + PoC refinement 第一版

日期：2026-12-27。

新增 `mango/dynamic/taint_assist.py`：

- `build_taint_messages(packet)`：把 dynamic_poc_assist 的 evidence packet
  （propagation_evidence / guard / reachability / input_dependency / path_priority）
  交给 LLM，要求返回严格 JSON：
  `taint = tainted|blocked|unknown`、confidence、reason、required_fields、candidates
- `parse_taint_reply(raw, allowed_params, max_candidates, max_value_len)`
  用 dynamic_poc_assist.parse_suggestions 校验 PoC 候选（字段白名单、长度、去重）
- `analyze_for_folder(folder, result, report, chat, ...)`：一次调用，回填
  chain_index/function；不改变任何 verdict

约束：模型只输出分析/候选，崩溃结论仍由 request_oracle / dynamic 执行决定。

测试：
- tests/test_taint_assist.py 4 个（消息内容、parse、unknown 归一化、analyze 集成）
- 全量 608 passed / 4 skipped
