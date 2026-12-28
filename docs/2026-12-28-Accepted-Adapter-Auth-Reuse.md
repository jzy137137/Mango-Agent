# accepted adapter 登录流复用到 dynamic 阶段（Round 10）

> **Round 15 update**：登录不持久化的根因已定位为 AdapterExecutor 启动服务时
> rootfs `/proc` 未挂载；挂载后 DIR-825 客户端键自动生成，base64 admin 登录
> 后 `GET /index.asp` 返回 HOME。strict profile-less v5 已 accepted→dynamic，
> truth 1/4。本文保留 Round 10 的历史 auth-reuse 验证。

日期：2026-12-28。

## 动机

Round 9 确认 DIR-825 strict blind 的 4 个已知漏洞函数全部漏报（truth recall 0/4），
且 accepted adapter 的登录序列在 dynamic 阶段没有被复用：

- accepted adapter 用 `AdapterExecutor` 维护 `self._cookies`；
- dynamic 阶段（`new_firmware_runner` → `auto_loop`）对每个 report 重新建一个
  `ServiceSession`；
- 旧 `ServiceSession` 只支持 bootstrap/auth_flow 后的单个 `self.cookie`，不会
  保存登录响应里的 Set-Cookie，也没有来自 accepted adapter 的 pre-requests。

## 实现

### 1. ServiceSession cookie jar

`mango/dynamic/dynamic_runner.py`：

- 新增 `ServiceSession.cookie_jar`；
- 每次 HTTP 响应解析所有 `Set-Cookie: name=value`（忽略 Path 等属性）；
- 后续请求把 jar 里的 cookie 追加到 Cookie 头，保留显式 Cookie / bootstrap /
  `uid=<portal_session_uid>` 的旧逻辑，不覆盖同名 cookie。

### 2. accepted adapter auth flow → dynamic pre_requests

`mango/dynamic/new_firmware_runner.py`：

- 新增 `_accepted_auth_pre_requests(adapter)`：
  - 收集 accepted adapter 的 HTTP 请求序列；
  - 只有序列里存在 login/logon/signin/auth 路径（或动作名）的 **POST** 时才启用；
  - 只取到最后一个 login/auth POST 为止，不把后续普通页面 GET 带入动态阶段；
  - 保留 method/path/headers/body 和 Basic/Bearer auth 头；
  - 用 `dynamic_pre_requests.validate` 校验后返回；
- `run_new_firmware`、`run_new_firmware_with_repair`、`run_new_firmware_live`
  都把结果放进 `dynamic_kwargs["pre_requests"]`；
- AC20 这类只有登录页 GET、没有 login POST 的 adapter 不启用 pre-requests。

## 真实验证（非 blind）

用旧的 `docs/evidence/2026-12-26-dir825-heldout/zero_hint_accepted_adapter.json`
作为已接受 adapter，在 clean DIR-825 rootfs 上运行新的
`new_firmware_runner`，验证“登录流复用”这条管道：

- 每个 trigger 前都执行了：
  - `GET /login.asp`
  - `POST /login.cgi`
- 但 login POST 响应仍是 320B 的登录页跳转脚本（不是 index.asp），响应未设置
  Set-Cookie；
- 因此 trigger 请求仍没有 Cookie，4 个已知正例全部 `dynamic_no_crash`；
- truth 离线评测仍是 **recall 0/4**。

证据：

- `docs/evidence/2026-12-28-dir825-auth-reuse/result.json`
- `docs/evidence/2026-12-28-dir825-auth-reuse/run.log`
- `docs/evidence/2026-12-28-dir825-auth-reuse/reports/*/dynamic.json`
- `docs/evidence/2026-12-28-m4-evidence-validator/dir825-auth-reuse-truth.json`

结论：pre-request/cookie 运输机制已在真实服务上执行；DIR-825 的剩余问题是
**登录没有成功**（字段/base64、页面挑战 graph_id、运行时 auth-key harness 等），
不是把 cookie 带入 dynamic 的管道。旧 DIR-825 `zero_hint_accepted` 的 acceptance 是
`http_body_contains index.asp`/`file_exists /tmp`，其 `http_body_contains`
对历史中任意 HTTP 响应生效；这次 login POST 返回登录页，不能把该历史 accepted
当作“认证成功”的证明。

## 验证

- full suite：**693 passed / 4 skipped**
  （`runs/unittest-round10-auth-reuse-full.txt`）
- targeted：`test_dynamic` + `test_new_firmware_runner` + `test_new_firmware_pipeline`
  **63 tests pass**
- 新增测试：
  - `test_set_cookie_is_stored_and_sent_on_next_request`
  - `test_live_runner_passes_accepted_auth_pre_requests`
  - `test_auth_pre_requests_only_for_login_post_sequence`

## 回归

- 6 case（完整重跑）：**21/22 = 95.5%**，仅漏 sub_40f700；
  证据见 `docs/evidence/2026-12-28-six-case-regression-round10/`。
- AC20 strict profile-less v9（当前代码、无 support/runtime profile、无 hints）：
  - attempt1 request_login_page 失败 → runtime_probe（连接拒绝）
  - attempt2 accepted → dynamic_done **11 records / 7 positive** / 122.6s
  - validator `ok=true / blind_evidence=true`；离线 truth 7/11 tested，precision null
  - 证据：`docs/evidence/2026-12-28-ac20-strictblind-clean-v9/`

## 边界

- 这次验证使用的是历史 accepted adapter，**不是 profile-less blind 成功**；
- 它只证明 auth pre-requests/cookie jar 运行正常，不证明 DIR-825 登录成功；
- 仍需要通用的凭据/会话发现或运行时 auth precondition 干预，才能让 DIR-825
  truth recall 从 0/4 提升。
