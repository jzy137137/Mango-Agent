# 新固件自动闭环 Round 9：fresh proposed adapter 进 AutoRepairLoop，LLM 修复超时

日期：2026-12-27（goal-d096d929 Round 9）。

- fresh StagedDiscoveryAgent → fresh AdapterComposer 已在 Round 8 成功（adapter_proposed 5 actions）。
- Round 9 把 fresh proposed adapter 送进 AutoRepairLoop:
  - VM 通过 SSH 反向隧道访问 host Qwen: `127.0.0.1:18080 -> host`
  - `chat=chat_completion(local_config)`；max_rounds=2；repair_max_tokens=700
  - acceptance 固定为 `http_body_contains index.asp` + `file_exists /tmp`
  - 结果：**900s timeout (RC 124)**；日志只有
    `[repair-loop] attempt 1: HTTP Service Bootstrap`
  - 期间 VM→Qwen 200，llama-server CPU 活跃 → 应该卡在模型修复调用（或单轮 attempt 后等待回复）
  - 没有拿到 accepted，也没有进入 auto_loop
- 下一步：减小 prompt/repair max_tokens 或提高 timeout，重试；需要先清理被中断的 snapshot/Qwen 队列（如果还有残留）。

## Evidence

- docs/evidence/2026-12-27-new-firmware-dir825-repair-fresh/run-repair-fresh.log
