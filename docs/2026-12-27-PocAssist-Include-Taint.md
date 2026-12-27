# 把 taint_assist 接进 PocAssist

日期：2026-12-27。

`dynamic_poc_assist.suggest_for_folder(..., include_taint=True)`：

- 先按原逻辑让 LLM 生成有界 PoC 候选
- 然后对同一 chain 用同一 chat 回调调用 `taint_assist.analyze_for_folder`
  - 复用 build_messages 的 evidence packet（propagation/input_dependency/path_priority）
  - 结果写入 `poc-assist.json` 的 `chain["taint_analysis"]`
  - markdown 显示 `LLM taint: <verdict> confidence ... reason`
- 失败只写 `taint_error`，不影响原候选/verdict
- `scope.include_taint` 记录是否启用
- 默认 `include_taint=False`，保持旧调用行为

测试：test_dynamic_poc_assist 新增 include_taint 集成测试（fake chat 两次回复），
全部 609 passed / 4 skipped。
