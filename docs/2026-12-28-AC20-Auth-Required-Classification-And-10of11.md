# AC20 认证门槛分类与 strict-blind 10/11（Round 25）

日期：2026-12-28。

> **Round 26 更正（2026-12-29）**：C0003 的 `302 -> login.html` 是
> `form_fast_setting_wifi_set` 在 `ssid` 为空时自己调用的 `websRedirect`，
> 不是 R7 认证层拒绝；`g_User`/`g_Pass` 为空时 R7 反而放行。真正缺口是
> 外层 `ssid` 字段与 `timeZone` 的 guard 形状。v24 已修到 11/11，详见
> `docs/2026-12-29-AC20-Direct-Page-Fields-And-Sscanf-Shape-11of11.md`。

## 结果

AC20 在严格盲测参数
`--no-support-profile --no-runtime-profiles --no-auto-hints` 下的完整
pipeline v23：

- accepted → `dynamic_done`
- **11 records / 10 positive**
- repair：2 rounds 后 accepted；1 次模型调用、9174 tokens、170.3s
- 9 次 report 间服务重启全部 `status=executed / ok=true`
- pipeline metadata：
  - `profile_assisted=false`
  - `support_profile_used=false`
  - `runtime_profiles_used=0`
  - `auto_hints_used=false`
  - `hints_count=0`
- `evidence_validator validate`：`ok=true / warnings=[] /
  blind_evidence=true`
- truth（`data/truth-ac20.json`）：
  `tested_truth=11 / tp=10 / fn=1 / recall=0.9091 / precision=null`
- 唯一剩余漏报仍是 **`form_fast_setting_wifi_set`**

与 v22 相比，truth 命中数不变；v22 把 5 条登录重定向载荷记为 `no-crash` /
`dynamic_no_crash`，v23 保守地记为 `auth-required` / `dynamic_unverified`。
Round 26 进一步确认：该重定向由 handler 的 `ssid` 空值守卫产生，而不是
认证层拒绝。这不是新增命中，也不能被当成“没有漏洞”。

## 通用修复：`auth-required` 行状态

### 1. 响应识别

`dynamic_rules.auth_challenge()` 只识别两类可确认的认证门槛：

- HTTP `401` / `403`；
- `3xx` 且 `Location`（URL-decode 后）包含 `login` / `logon` /
  `signin` / `sign-in` 的登录页重定向。

普通 `200` 页面即使包含登录表单也不猜测，避免把业务页面误判成认证门槛。
`ServiceSession.request()` 仅在本次既未崩溃、也未失联时把 `no-crash` 改写为
`auth-required`，并记录：

- `auth_challenge.kind`（`login-redirect` / `access-denied`）
- `auth_challenge.http_status`
- `auth_challenge.location`
- 人类可读的 `note`

### 2. 链级判定与汇总

`auth-required` 不是 `no-crash`：链里只要出现该状态，`chain_verdict()` 不再
给出 `dynamic_no_crash`，而是落为 `dynamic_unverified`。`summarize()` 的
状态计数单列 `auth-required`，并在 note 中说明这是登录重定向/401/403。

### 3. 对照组与校验器

`evidence_validator` 允许对照组自身为 `auth-required`（例如访问 `/` 会跳
登录页）仍接受链级 `dynamic_no_crash` 断言：对照组没有崩溃，只是需要认证。
这不会把 `auth-required` 变成正向证据。

实现不包含任何固件名、路径或凭据特判。

## AC20 最后一个 truth 为什么仍未命中

本轮用运行中的 AC20 httpd 进程做了运行时内存读取和 R7 反汇编调查，证据见
`auth-runtime-evidence.md`：

- `g_User`（`0x4ffa7c`）与 `g_Pass`（`0x4ffabc`）运行时全 0；
- `main` 通过 `getwebuserpwd()` 从 `sys.username` / `sys.userpass` 读取，
  经 `GetValue` 转给 cfms 配置服务；
- accepted adapter 只启动 httpd，未启动 `cfmd`；在临时 rootfs 中启动 cfmd
  失败于 `get mtd size is fail`，无法建立配置服务；
- 受保护请求持续得到 `302 -> /login.html`，而 `/login/Auth` 的不同密码输入
  都没有产生可用的认证结论。

Round 25 当时据此判断 C0003 没有进入业务 handler；Round 26 复核证明这一
判断错误：handler 已被调用，只是在 `ssid` 为空时自己跳转到 `login.html`。
本轮没有通过注入内存、伪造凭据或按固件名跳过认证来制造命中；当时该 truth
仍保留为未证实。

## 验证

- 目标测试：77 tests（`test_dynamic` + `test_evidence_validator`），1 项
  Windows 符号链接跳过
- 全量测试：**745 passed / 4 skipped**
- 6 case 完整回归：**21/22 = 95.5%**，全部 rc=0，结束后无残留 80 监听；
  详见 `docs/2026-12-28-Six-Case-Regression-Round17.md`
- AC20 v23：`ok=true / warnings=[] / blind_evidence=true`；
  truth `10/11`、`recall=0.9091`、`precision=null`

## 限制

- `auth-required` 只覆盖可确认的登录页重定向和 401/403；若固件用 `200`
  页面承载登录挑战，当前仍无法识别，不能把 `dynamic_no_crash` 当安全。
- `auth-required` 仍然只表示“未证实到达目标 sink”；Round 26 已确认 C0003
  的跳转是 handler 自身守卫，不是认证层。cfmd 的配置服务与 MTD 依赖仍然
  存在，但不再是该 truth 的阻塞原因。
- 无负例 truth，precision 仍为 `null`；严格盲测 metadata 通过只说明没有
  使用 profile/hints，不等于外部独立复现。

## 证据

- `docs/evidence/2026-12-28-ac20-strictblind-auth-required-v23/`
  - `result.json`、`validate.json`、`truth.json`
  - `remote-dynamic/C0003/dynamic.json`
  - `auth-runtime-evidence.md`
- `docs/evidence/2026-12-28-six-case-regression-round17/`
