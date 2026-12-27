# 新固件自动闭环 Round 6：AdapterComposer 1200s 仍 timeout

日期：2026-12-27（goal-d096d929 Round 6）。

- 已保存 fresh staged facts (`facts_extracted`, etc/rc.d/rcS)
- 复制 local 7B config，将 timeout_seconds 300→1200，max_tokens 仍 1200
- 用同一 staged JSON 再调 `AdapterComposer.compose(staged)`：
  - 等了 >600s，后台续等
  - 最终仍 `adapter_invalid`
  - `RuntimeAgentError: local model request failed: timed out`
  - actions 0
- 结论：不是单纯 timeout 阈值；可能是前一次 timeout 的 llama-server 请求仍在生成/排队，需要重启本地 server 清空队列；或 1200 max_tokens + ~3.7 tok/s 导致请求耗时超过预期。
- 下一轮：重启 model server（确认新 PID）→ 可把 adapter_composer_max_tokens 降到 ~700-900 或换3b -> 单次 compose（不要在前面留 timeout 请求）。
- 本轮无代码变更；只能证明直接加 timeout 不够。
