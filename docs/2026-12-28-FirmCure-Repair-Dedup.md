# FirmCure：单点修复与重复失败去重（2026-12-28）

## 改了啥

- `adapter_fingerprint(adapter)`：SHA256（忽略 evaluator-owned `acceptance` 与 metadata `other`）
- `AutoRepairLoop.run` 增加 `seen_adapters`：
  - 同一 adapter 再次出现（例如模型返回原样 JSON）→ 停止并返回 `status=duplicate_adapter`
  - 不再把预算浪费在重复同一 adapter 上
- 每次 repair 后调用 `summarize_adapter_change(previous,current)`：
  - 记录 `changed_fields`、`changed_actions`、`single_point`
  - 写入 `repair_history[-1]["repair_change"]` 和 `trace[-1]["repair_change"]`
  - `single_point` 的判定：只改变 actions 且只改变 1 个 named action
  - 多点修改会 log `multi-point repair: ...`（目前是观测/提示，不硬拒绝，不破坏 LLM 可能必要的重写）
- 原有 failure_signature 重复检测、`previous_repairs`、max_rounds 仍保留。

## 为什么这是 FirmCure 的“去重”

FirmCure 的 Reflective Synthesis 每次只做一个 targeted change，并通过 repair history 知道
哪些已经试过。我们原来的 prompt 已要求 one change，但没有代码级去重；现在：
- 重复 adapter → 立即停；
- 每个 repair 的 change 范围可观测（single_point / changed_actions）；
- `repair_history` 继续跨轮累计。

## 验证

- 全量测试：**649 passed / 4 skipped**
- 新增 `tests/test_repair_loop_dedup.py` 3 tests：fingerprint 忽略 acceptance、single/multi change summary、duplicate_adapter 提前停止。
- 之前 M32 v9（fccd22b, startup_plan 已入 prompt）仍 dynamic_done 2 records / 1 positive。
- 本轮 dedup 改动后**尚未重跑完整 6 case**；按路径影响分析 case_runner 不使用 AdapterComposer/repair_loop，全量单测过。
