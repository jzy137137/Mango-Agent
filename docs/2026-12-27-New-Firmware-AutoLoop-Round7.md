# 新固件自动闭环 Round 7：composer context 窗口问题

日期：2026-12-27（goal-d096d929 Round 7）。

- 实际 18080 上跑的是 **Qwen2.5-14B**（`-c 4096 -t8 -ngl24`），不是 7B config 的模型名。
- Stage1 曾在 14B 4096 上成功（facts_extracted）。
- 重跑一次 compose（重新加载的 14B 4096）得到：
  - `ConnectionResetError: [WinError 10054] 远程主机强迫关闭了一个现有的连接。`
  - status adapter_invalid, actions 0
- 推测：compose prompt（system 2558 chars + staged ~9188 chars）+ max_tokens1200 超过 context 4096，server 崩。
- 尝试以 `-c 8192` 启动 14B：18080 超过 7 分钟未 ready（无 llama-server 进程），失败；7B 快速启动也未成功。
- 结论：下一轮应 **压缩 compose prompt**（去掉不需要的 briefing 字段）后继续用 14B 4096，或让 7B c8192 真正 ready；不是简单 timeout 问题。
- 本轮无代码变更；有 compose 失败证据。
