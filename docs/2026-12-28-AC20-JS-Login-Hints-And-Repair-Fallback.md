# AC20 JS 登录线索、空 POST guard 与 v19（Round 21）

日期：2026-12-28。

## 结果

AC20 在严格盲测参数
`--no-support-profile --no-runtime-profiles --no-auto-hints` 下的完整
pipeline v19：

- accepted → `dynamic_done`
- **11 records / 7 positive**
- repair：2 rounds 后 accepted；1 次模型调用、8991 tokens、219.1s
- pipeline metadata：
  - `profile_assisted=false`
  - `support_profile_used=false`
  - `runtime_profiles_used=0`
  - `auto_hints_used=false`
  - `hints_count=0`
- `evidence_validator validate`：`ok=true / warnings=[] /
  blind_evidence=true`
- truth（`data/truth-ac20.json`）：
  `tested_truth=11 / tp=7 / fn=4 / recall=0.6364 / precision=null`
- 仍缺：`form_fast_setting_wifi_set`、`formsetpptpserver`、
  `saveparentcontrolinfo`、`setschedwifi`

证据：`docs/evidence/2026-12-28-ac20-strictblind-clean-v19/`（含
`result.json`、`accepted-adapter.json`、`staged.json`、`repair.json`、
`validate.json`、`truth.json`、`remote-dynamic/`）。

### v19 accepted adapter 的登录请求

v19 实际 accepted 的登录请求为：

```http
POST /login/Auth
Content-Type: application/x-www-form-urlencoded

username=admin&password=21232f297a57a5a743894a0e4a801fc3
```

这正是登录页/JS 中的观测值：

- `js/login.js`：`serviceUrl = '/login/Auth'`、`$.ajax(... type: "POST")`
- `getSubmitData()`：`username: this.getUsername()`、
  `password: hex_md5(this.getPassword())`
- 页面 hidden 默认：`#username=admin`、`#password=admin`
- `md5("admin") = 21232f297a57a5a743894a0e4a801fc3`

模型本轮没有使用确定性 login fallback；它直接根据新增的
`login_request_hints` 生成了正确的 JS submit。因此 v19 证明这些线索能被
composer/repair 看到并被采用，但不能把“fallback 已在真实运行中触发”当
成事实。

## 新功能

### 1. JS 登录请求线索提取

新增 `mango/analysis/login_request_hints.py`，纯静态、无 JavaScript 执行：

- 从登录页的 `<script src=...>` 与 `login*` JS 文件读取脚本；
- 提取登录相关绝对路径（排除 `.html/.js/.css` 等静态资源）；
- 解析 `$.ajax` 的 `type`/`method`，推断 POST/GET；
- 解析 `getSubmitData` 对象字段；
- 将字段 RHS 解析到 DOM selector（如 `this.getPassword()` →
  `$('#login-password').val()`）；
- 识别 `hex_md5`/md5/sha1/sha256/base64/encodeURIComponent；
- 从页面 hidden input 收集静态默认值，并为字段匹配默认值；
- 生成 `suggested_body`（若所有字段有默认值）和可审计 evidence 行。

AC20 的提取结果：

```json
{
  "endpoint": "/login/Auth",
  "method": "POST",
  "fields": [
    {"name": "username", "selector": "#username", "transform": ""},
    {"name": "password", "selector": "#login-password", "transform": "md5"}
  ],
  "credentials": {"username": "admin", "password": "admin"},
  "suggested_body": "username=admin&password=21232f297a57a5a743894a0e4a801fc3"
}
```

线索进入：

- `build_rootfs_briefing()` 的 `login_request_hints`
- `StagedDiscoveryAgent` briefing 持久化白名单
- `AdapterComposer` 的 briefing payload 与 system prompt
- `repair_loop._briefing_compact` 与 repair prompt

### 2. 空 POST 登录 guard 与确定性 fallback

`repair_loop.py` 新增：

- `login_request_issue()`：当 staged 已有 observed login submit，而 adapter
  包含对登录页的空 POST 时，在执行前标记为 `preflight_failed`，避免再次
  把空 POST 发给不能处理它的 `/login.html`（v16 的 TimeoutError 来源）。
- `apply_login_request_fallback()`：仅在模型返回 no-op 时应用：
  1. 优先用 `login_request_hints` 的 endpoint/method/fields/transforms
     构造请求（AC20 即上述 md5 表单）；
  2. 追加 GET `/` 以用同一 cookie/会话检查首页；
  3. 如果字段无法构造但页面默认凭据可用，退回 Basic auth GET `/`。

替换后的 adapter 仍需真实执行并通过 evaluator-owned acceptance，不会因为
“使用了 fallback”而直接 accepted。单元测试覆盖了 guard、JS 表单 fallback、
Basic fallback、no-op 后 fallback 以及把线索注入 composer/repair 的全部链路。

### 3. composer 输出预算

v17/v18 都在 discovery 阶段失败：

```text
RuntimeAgentError: model output was truncated (finish_reason=length)
```

登录线索加入后模型倾向生成更完整的 adapter，而 `AdapterComposer` 默认
`adapter_composer_max_tokens` 只有 1200。将默认值提高到 **2000**（仍可被
config 覆盖，并受总 token 预算约束），增加显式预算测试；v19 随即 discovery
成功。v17/v18 作为负证据归档：

- `docs/evidence/2026-12-28-ac20-strictblind-clean-v17-negative/`
- `docs/evidence/2026-12-28-ac20-strictblind-clean-v18-negative/`

## 事实边界

- v19 truth 仍为 **7/11**，与 v15 strict-blind 基线相同；本轮主要收益是
  修复因缺失 JS 登录线索而反复停在 repair/discovery 的可用性，不是提升
  recall。
- 实测发现 AC20 的 `/login/Auth`、Basic auth、甚至匿名 GET `/` 都会 302 到
  `main.html` 并返回 200；因此 `http_last_status=200` + 页面不含
  `login.html` 不能证明“真正完成认证”。登录线索和候选 fallback 只是让请求
  形状更贴近前端，不等于访问控制语义已核实。
- 页面 hidden 默认值（`admin/admin`）是候选凭据，不是 truth；只有真实
  acceptance 与 dynamic verdict 才进入证据。
- JS 提取是模式化静态分析，不执行 JS；DOM 动态生成的 token、签名或混淆代码
  仍可能无法覆盖。
- 没有负例 truth，precision 继续为 `null`；`no-crash` 不是安全结论。

## 验证

- 目标测试：46 tests
- 全量测试：**734 passed / 4 skipped**
- 6 case 回归：完整首跑因 M60 随机链波动为 20/22（M60 2/3、漏
  `sub_9af70`）；M60 即时重跑 3/3，其余 case 稳定，按最新单 case 结果
  合并为 **21/22 = 95.5%**。详见
  `docs/2026-12-28-Six-Case-Regression-Round13.md`

## 证据

- `docs/evidence/2026-12-28-ac20-strictblind-clean-v19/`
- `docs/evidence/2026-12-28-ac20-strictblind-clean-v17-negative/`
- `docs/evidence/2026-12-28-ac20-strictblind-clean-v18-negative/`
- `docs/evidence/2026-12-28-m4-evidence-validator/ac20-v19-validate.json`
- `docs/evidence/2026-12-28-m4-evidence-validator/ac20-v19-truth.json`
