# 新固件自动闭环 Round 8：fresh Stage1 → fresh AdapterComposer 全通

日期：2026-12-27（goal-d096d929 Round 8）。

## 关键结果

- DIR-825 heldout（无 case/profile/recipe/truth）fresh StagedDiscoveryAgent:
  `facts_extracted`（上一轮 238.1s）
- 以 fresh **14B c4096** 重启（PID 36540，redirected stdout）后：
  - 38s ready
  - compose max_tokens=512 → `adapter_invalid`，`finish_reason=length`（模型输出截断）
  - 改 max_tokens=1200 同 server 重试 → **`adapter_proposed`，actions=5**
- 因此 **Stage1 → AdapterComposer** 这段现在是真的现场自动跑通（不是读旧 evidence adapter）。
- 之前同一 compose 的 timeout/ConnectionReset 很可能是模型服务状态/尚未 ready/残留队列导致，而不是 context 溢出（实际 prompt≈2697 tokens < 4096）。
- 下一步：把这份 fresh proposed adapter 交给 AutoRepairLoop 自动修复；成功后 → auto_loop(auto_endpoint) → dynamic verdict。

## Evidence

- docs/evidence/2026-12-27-new-firmware-dir825-compose-success/compose-result.json
- .../compose.log
- .../compose-truncated-512.json
