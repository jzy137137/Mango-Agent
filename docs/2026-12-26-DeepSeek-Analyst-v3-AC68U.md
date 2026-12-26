# DeepSeek API Analyst Harness v3：AC68U 自动 accepted

日期：2026-12-26。

## 结果

- **accepted**：最终 adapter 的 http_request `GET /login.cgi` → HTTP 200
  → `/Main_Login.asp`（Server httpd/2.0）
- 无 AC68U hash 专项 hints；没有手工修改 adapter 的步骤
- v3 与 compaction/nudge 总成本：约 110 calls / 1,523,529 tokens
- 关键修复：`submit_adapter` 必须固定 `acceptance=[{"kind":"http_status","status":200}]`；
  之前 v3 提交的 acceptance 是 null，即使 HTTP 200 也只会 status=executed，永远不会被判定 accepted

## v3 改进

- temperature=0.25（修 deterministic 重复）
- 重复 shell 命令检测（相同命令不执行）
- 4 次 shell 后强制 submit
- context compaction：保留当前 best adapter + 最近 attempt + 自动提取的
  `missing_paths` / derived suggestions
- 可切换 `ANALYST_MODEL=deepseek-reasoner`

## 探索过程

- 经历多次 submit：nvram commit 崩、wait_port timeout、证书生成失败、
  GET / 与 GET /index.asp RemoteDisconnected 等
- 共 110+ calls；大部分来自不断尝试和上下文重复
- 在 nudge1 小上下文里，API 先选了 `/index.asp` 失败；
  续接（未额外告诉路径）后它自主换成 `/login.cgi` → accepted
- nudge2 是人工明确指定 /login.cgi 的验证（3,370 tokens），不计为自主发现

## 备注

- 通用 playbook 里包含 wait_port timeout、cert、候选入口等通用诊断建议；
  不是 AC68U hash 定向的 RuntimeProbeAgent hints
- 代价较高：约 1.5M tokens；尚需压缩/减少无效探索。但链路本身已经 proof-of-concept 成功。
