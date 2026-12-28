# AC20 auth pre-request scope 与 strict-blind 8/11（Round 22）

日期：2026-12-28。

## 结果

AC20 在严格盲测参数
`--no-support-profile --no-runtime-profiles --no-auto-hints` 下的完整
pipeline v20：

- accepted → `dynamic_done`
- **11 records / 8 positive**
- repair：2 rounds 后 accepted；1 次模型调用、8787 tokens、165.0s
- 8 次 report 间崩溃服务重启全部成功
- pipeline metadata：
  - `profile_assisted=false`
  - `support_profile_used=false`
  - `runtime_profiles_used=0`
  - `auto_hints_used=false`
  - `hints_count=0`
- `evidence_validator validate`：`ok=true / warnings=[] /
  blind_evidence=true`
- truth（`data/truth-ac20.json`）：
  `tested_truth=11 / tp=8 / fn=3 / recall=0.7273 / precision=null`

本轮新增命中 **`setSchedWifi`**。剩余三个漏报：

- `form_fast_setting_wifi_set`
- `formsetpptpserver`
- `saveparentcontrolinfo`

证据：`docs/evidence/2026-12-28-ac20-strictblind-clean-v20/`（含
`result.json`、`accepted-adapter.json`、`validate.json`、`truth.json`、
`remote-dynamic/`）。

## 为什么 v19 漏 `setSchedWifi`

v19 将 accepted adapter 的登录序列作为 `pre_requests` 在每个 payload 前
重复执行。C0007 的现象：

- chain 1 的 64B 请求返回 `no-crash`（`{"errCode":0}`）；
- 下一轮 200B 请求之前先再次发送 `POST /login/Auth`，这次 pre-request
  触发 `SIGSEGV`，被记为 `env-broken`；
- 结果 chain 1/3 都是 `dynamic_unverified`，函数判为 no-positive。

对照组（Round 18 的 v15 accepted-adapter replay）没有重复 POST pre-request，
chain 1 在 **200B** 直接 crash。这说明重复登录请求抢占了延迟 crash 的
归因，而不是 64B 请求本身没有效果。

## 通用修复：auth pre-request scope

`dynamic_pre_requests` schema 新增顶层 `scope`：

- 默认 `per_request`：保持既有的手工/recipe pre-request 语义，每个 payload
  前执行；
- `chain`：accepted adapter 的登录序列只在该 chain 第一个 payload 前执行
  一次，后续 payload 复用共享 `ServiceSession` 的 cookie。

`new_firmware_runner._accepted_auth_pre_requests()` 现在把登录序列标为
`scope=chain`；recipe 自带的 `pre_requests` 仍每 payload 执行，不改变已有
模板/状态设置行为。

C0007 的局部 scoped 复验（证据
`docs/evidence/2026-12-28-ac20-c0007-scoped-auth/result.json`）：

- chain 1：64B → no-crash（仅一次 `/login/Auth` pre-request）；
- 200B → **SIGSEGV**；
- `dynamic_crash` ×1，函数 positive。

在 v20 完整 pipeline 中，`setSchedWifi` 因此恢复为 positive，truth 从
v19 的 7/11 提升到 **8/11**。

## 仍未解决的认证事实

对剩余漏报的 live 检查发现：AC20 受保护 handler
`/goform/fast_setting_wifi_set` 在以下方式下都仍返回 302 到 `login.html`：

- 匿名；
- HTTP Basic `admin/admin`；
- `/login/Auth` `username=admin&password=md5(admin)` 返回的 cookie；
- 先 GET `/login.html` 取 cookie、带 jQuery 风格 AJAX headers
  （`X-Requested-With`/`Referer`）后再 `/login/Auth` 的 cookie。

同时，匿名 GET `/` 和登录请求都会 302 到 `main.html` 并返回 200。这说明：

- v19/v20 accepted adapter 的 `/login/Auth` 请求虽然形状正确，但
  **不能证明已经通过认证**；
- `http_last_status=200` + 页面不含 `login.html` 的 acceptance 语义仍然
  不足以证明访问控制状态；
- `form_fast_setting_wifi_set` 的漏报可能与真实认证/凭据/会话逻辑有关，
  不能靠继续猜隐藏默认值来声称修复；
- `formsetpptpserver`（当前 `{"errCode":0}`）和
  `saveparentcontrolinfo`（`{"errCode":1}`）则是另一类参数/字段/校验问题。

## 验证

- 目标测试：81 tests（dynamic / dynamic_pre_requests / new_firmware_runner）
- 全量测试：**737 passed / 4 skipped**
- 6 case 完整回归：**21/22 = 95.5%**，全部 rc=0，结束后无残留 80 监听；
  详见 `docs/2026-12-28-Six-Case-Regression-Round14.md`

## 限制

- `scope=chain` 假设一次登录后的 cookie 在 server 侧持续有效；若某些服务
  每请求都失效会话，后续 payload 可能变为未认证。后续可在检测到 401/登录
  跳转时重新认证，而不是无条件每 payload 登录。
- 无负例 truth，precision 仍为 `null`；`no-crash` 不是安全结论。
- 本轮没有按固件名特判；修复来自 pre-request 生命周期的通用观测。

## 证据

- `docs/evidence/2026-12-28-ac20-strictblind-clean-v20/`
- `docs/evidence/2026-12-28-ac20-c0007-scoped-auth/result.json`
- `docs/evidence/2026-12-28-m4-evidence-validator/ac20-v20-validate.json`
- `docs/evidence/2026-12-28-m4-evidence-validator/ac20-v20-truth.json`
