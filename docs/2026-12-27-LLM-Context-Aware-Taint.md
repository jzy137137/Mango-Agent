# LLM context-aware taint / PoC 提示增强

日期：2026-12-27。

## 改动

`dynamic_poc_assist.build_messages` 的数据包增加：

- `propagation_evidence`：从 report flow.chain.propagation 取 source→sink 证据条目
  （function/function_address/kind/via/index/code/api）
- `input_dependency`：coverage-feedback 的 differential-coverage 输入敏感信号
- `path_priority`：propagation-based sink-distance proxy

SYSTEM_PROMPT 增加一句：把 propagation_evidence / input_dependency 当作 taint-like
context，判断 source value 是否能到 sink；invalid_input / not_reached 不是 no_crash。
LLM 生成的候选 reason 需引用相关 evidence。

测试：test_dynamic_poc_assist 断言 packet 包含 propagation_evidence / input_dependency /
path_priority；全量 604 passed / 4 skipped。

## 边界

这仍是 candidate refinement prompt，不是专用 LLM taint analyzer，也没有真正 LLM
taint propagation 判定器；但 LLM 现在能看到 source→sink propagation 与 input-sensitive
coverage 证据，而不是只看 guard_excerpt。
