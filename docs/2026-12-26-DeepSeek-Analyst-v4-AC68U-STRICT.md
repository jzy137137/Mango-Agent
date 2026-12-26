# DeepSeek API Analyst Harness v4（严格版）：AC68U accepted

日期：2026-12-26。

## 结果

- **accepted**：`GET /login.cgi` → HTTP 200 → `/Main_Login.asp`（Server httpd/2.0）
- **严格条件**：
  - fresh rootfs
  - 无 AC68U 专项 hints / RuntimeProbeAgent hash 规则
  - 无人工 nudge / 路径提示 / 手工改 adapter
  - system prompt 只含通用调试 playbook，不含具体 `/login.cgi` 等路径候选
- 成本：**18 calls / 192,077 tokens**（≤20 calls 达标；token 目标 ≤50k 未达到，但从 ~1.5M 降至 192k）

## 自动闭环（关键）

v4 的 `submit_adapter` 增加了确定性自动反馈：

- 从失败文本自动补 `dev/nvram` 空文件
- `wait_port` 超时自动把 timeout 提到 40 并重跑
- `authenticated_http_request` 发生 `RemoteDisconnected` 后自动尝试通用入口候选，
  最终 `/login.cgi` 成功
- 始终固定 `acceptance=[{"kind":"http_status","status":200}]`（修复了 v3 无法判定的 bug）

## 提交序列

- attempt1：自动补 `/dev/nvram`
- attempt2/3：自动提高 wait_port timeout
- attempt4：入口 fallback `/` → `/login.cgi` → accepted

## 证据

见 `docs/evidence/2026-12-26-deepseek-analyst-v4-strict-ac68u/`。
