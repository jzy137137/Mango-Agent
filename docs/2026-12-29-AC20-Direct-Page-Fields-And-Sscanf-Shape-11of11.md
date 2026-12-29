# AC20 直接页面字段与 sscanf 跨链形状：strict-blind 11/11（Round 26）

日期：2026-12-29。

## 结果

AC20 在严格盲测参数
`--no-support-profile --no-runtime-profiles --no-auto-hints` 下的完整
pipeline v24：

- accepted → `dynamic_done`
- **11 records / 11 positive**
- repair：2 rounds 后 accepted；1 次模型调用、9126 tokens、171.9s
- 10 次 report 间服务重启全部 `status=executed / ok=true`
- pipeline metadata：
  - `profile_assisted=false`
  - `support_profile_used=false`
  - `runtime_profiles_used=0`
  - `auto_hints_used=false`
  - `hints_count=0`
- `evidence_validator validate`：`ok=true / warnings=[] /
  blind_evidence=true`
- truth（`data/truth-ac20.json`）：
  `tested_truth=11 / tp=11 / fn=0 / recall=1.0 / precision=null`
- 新增命中 **`form_fast_setting_wifi_set`**（C0003）

C0003 chain 1（`timeZone` → `strcpy`）在 v24 的首个载荷就得到 SIGSEGV：

```text
POST /goform/fast_setting_wifi_set
ssid=1&power=1&timeZone=-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA%3AB
status=crash, signal=SIGSEGV
```

`ssid` 与 `power` 是页面 JS 提供的伴随字段；`timeZone` 的 `-` 前缀与冒号
分隔来自同函数 sibling `sscanf` 与 guard 的 `*Var == 45`。

证据：`docs/evidence/2026-12-29-ac20-strictblind-11of11-v24/`（含
`result.json`、`accepted-adapter.json`、`validate.json`、`truth.json`、
`remote-dynamic/`、`pipeline.log`）。

## 更正 Round 25：C0003 不是认证阻塞

Round 25 看到 v23 的 C0003 返回 `302 -> login.html`，将其记为
`auth-required`，并推测 cfmd 未启动导致认证不可用。Round 26 的动态调试与
反汇编推翻了这一解释：

- `form_fast_setting_wifi_set`（`0x442148`）先用
  `websGetVar(wp, "ssid", "")` 取 `ssid`；为空时记录
  `no ssid set, just return.`，然后在 handler 内部
  `websRedirect(wp, "login.html")`（调用点 `0x4422bc`）。
- gdb 断点记录显示请求通过了 R7 和 `websFormHandler`，进入了
  `form_fast_setting_wifi_set`，之后才出现 `websRedirect`
  （`ra=0x4422bc`）。见 `c0003-handler-guard-evidence.md` 与
  `gdb-trace-handler-guard.log`。
- AC20 的 accepted adapter 没有启动 cfmd，`g_User`/`g_Pass` 为空；R7 的
  `g_User` 空分支因此在无管理员密码配置时放行请求。cfmd/MTD 是真实的
  独立环境问题，但不是 C0003 的阻塞原因。
- 对 v22/v23/v24 pipeline 来说，真正的缺口是外层 `ssid` 与
  `timeZone` 的守卫形状；cfmd 未启动使 `g_User`/`g_Pass` 为空，R7 的
  `g_User` 空分支放行请求。手工 cfmd 实验中管理员密码生效时还需要有效
  登录，但那不是 v24 pipeline 的阻塞点。

**影响**：`auth-required` 仍应保留为保守的“未验证”状态，因为 302 登录
跳转确实不能当 `no-crash`；但不能把所有登录跳转都归因于认证层，它也可能
来自 handler 自身的空字段守卫。Round 26 已把相关文案改为“未证实请求到达
目标 sink”，并说明可能是认证层或 handler 自身守卫。Round 25 文档与
`auth-runtime-evidence.md` 已补充更正说明。

## 通用修复

### 1. 直接 `$.post` 页面字段

`page_endpoint_analysis.scan_js_request_schemas()` 原先只解析
`setUrl` + submit 对象。AC20 的 `index.js` 使用直接
`$.post("goform/fast_setting_wifi_set", data, ...)`，页面字段由
`subObj` 经 `objTostring` 变成 `data`，因此此前不可见。

本轮增加：

- 识别直接 `$.post` 调用；
- 把 data 变量追溯到 `objTostring(subObj)` / 对象或数组字面量；
- 忽略 `//` 与 `/* */` 注释中的调用；
- 与原有 `setUrl` schema 合并。

AC20 `webroot_ro/js/index.js` 的解析结果：

```text
/goform/fast_setting_wifi_set:
[ssid, wrlPassword, power, timeZone, loginPwd]
```

`poc_build.build_requests()` 的伴随字段策略：

- 当 guard 能提取 helper token 时，保持原有行为，只补匹配 token 的页面字段；
- 当 helper token 为空时，补充该端点的非敏感页面字段；
- 始终跳过名字匹配
  `pass|pwd|token|csrf|session|auth|captcha|nonce|secret` 的字段。

因此 C0003 补上了 `ssid`、`power`，跳过 `wrlPassword` 与 `loginPwd`，不会
顺带修改管理员/无线密码。这里不把“有效会话”和“外层 ssid”混同为认证：
在 v24 pipeline 的 rootfs 中 cfmd 未启动，`g_User` 为空时 R7 放行；`ssid`
才是进入内层 `sub_441F30` 的必要外层字段。

### 2. 跨链 `sscanf` 形状与前缀

C0003 chain 1 的 guard 包含 `v2 == 2` 与 `*Var == 45`，但格式串
`"%[^:]:%s"` 在 sibling chain 0 的 `sscanf` sink 中，不在 chain 1 的
guard 文本里。此前 chain 1 只能生成普通 `A` 长串，既缺 `-` 前缀，也没有
冒号。

本轮增加：

- `poc_build.sscanf_hints_by_function()` 从同一函数的所有报告链中收集
  `sscanf` 格式；只有当该函数只有一个明确的格式时才下发提示；
- `guard_hints()` 从 `sscanf` sink 参数提取分隔符，并从
  `*Var == 45` 一类条件提取必需的 ASCII 前缀（本轮为 `-`）；
- `delimited_payloads(..., prefix=...)` 生成带前缀的分隔载荷；
- `dynamic_runner` 按函数地址把 hint 传入
  `adapt_chain(sscanf_hint=...)`，仅在链自身没有更具体 guard 形状时使用。

C0003 chain 1 生成的 `timeZone` 值包含：

```text
-AAAA...:B
-A:BBBB...
-CCCC...:D
...
```

既满足 `*Var == 45`，也能让冒号后的第二段成为长 `strcpy` 源。

### 3. 状态文案校正

`dynamic_rules` 与 `dynamic_runner` 中 `auth-required` 的说明改为：

- 登录重定向/401/403 可能来自认证层，也可能来自 handler 自身守卫；
- 该状态只说明“未证实请求到达目标 sink”，仍不能算 `no-crash`。

`auth-required` 的保守语义保持不变，避免回退到把 302 当安全。

## 验证

- 定向测试：页面分析 + `test_dynamic` 共 67 tests（1 项 Windows 符号
  链接跳过）；完整测试见下。
- 全量测试：**747 passed / 4 skipped**
- 6 case 完整回归：**21/22 = 95.5%**，全部 rc=0，结束后无残留 80 监听；
  详见 `docs/2026-12-29-Six-Case-Regression-Round18.md`
- AC20 v24：`ok=true / warnings=[] / blind_evidence=true`；
  truth `11/11`、`recall=1.0`、`precision=null`

## 限制

- `auth-required` 不是正向证据，且可能是 handler 内部的登录跳转；当前
  先把所有此类响应保守记为未验证，不声称已经区分出认证层与 handler 守卫。
- 直接 `$.post` schema 解析只覆盖“变量数据 + `objTostring` + 对象/数组
  字面量”的常见模式；内联 `JSON.stringify({...})`、复杂三元表达式和
  跨函数构造仍需后续支持。
- 页面字段只在 helper token 为空时批量补充，且会过滤敏感字段；这是为了
  避免修改密码，但仍可能带来非敏感字段的副作用。
- `sscanf` 跨链提示只在“函数内唯一格式”时启用；同函数多格式时保守放弃。
- truth 只覆盖 19 个已知函数中的 11 个（仍有 8 个未测试函数），无负例
  truth，precision 为 `null`；严格盲测 metadata 通过不等于外部独立复现。
- cfmd 的 MTD 初始化问题仍然存在；本轮没有把探索性的 cfmd 文件后端包装
  方案合入产品代码，也没有在 v24 中启动 cfmd。它不再被视为 C0003 的阻塞
  原因。

## 证据

- `docs/evidence/2026-12-29-ac20-strictblind-11of11-v24/`
  - `result.json`、`validate.json`、`truth.json`
  - `remote-dynamic/C0003/dynamic.json`
  - `c0003-handler-guard-evidence.md`
  - `gdb-trace-handler-guard.log`
  - `pipeline.log`
- `docs/evidence/2026-12-29-six-case-regression-round18/`
- `docs/2026-12-28-AC20-Auth-Required-Classification-And-10of11.md`（带
  Round 26 更正）
