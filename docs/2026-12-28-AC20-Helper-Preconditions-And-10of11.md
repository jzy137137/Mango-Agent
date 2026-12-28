# AC20 helper 前置字段与 strict-blind 10/11（Round 24）

日期：2026-12-28。

## 结果

AC20 在严格盲测参数
`--no-support-profile --no-runtime-profiles --no-auto-hints` 下的完整
pipeline v22：

- accepted → `dynamic_done`
- **11 records / 10 positive**
- repair：2 rounds 后 accepted；1 次模型调用、8925 tokens、150.8s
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

本轮新增命中 **`saveParentControlInfo`**。剩余唯一漏报：

- `form_fast_setting_wifi_set`（受保护 handler，真实认证/会话语义尚未解决）

证据：`docs/evidence/2026-12-28-ac20-strictblind-clean-v22/`（含
`result.json`、`accepted-adapter.json`、`validate.json`、`truth.json`、
`remote-dynamic/`）。

## 为什么 C0013 一直 errCode=1

旧静态证据（`runs/ac20-truth19-after-profile-return-sources/C0013`）
显示，`saveParentControlInfo` 的漏洞代码位于：

```c
if ( !compare_parentcontrol_time(a1) )
{
    s = malloc(0x254u);
    strcpy(s + 2, Var);   // Var = websGetVar(..., "deviceId", ...)
    ...
}
```

而 `compare_parentcontrol_time` 的实现读取 `time` 字段：

```c
s = websGetVar(a1, "time", ...);
if ( *s )
{
    sscanf(s, "%[^-]-%s", v14, v15);
    if ( !strcmp(v14, v15) )
        return 1;       // 输出 errCode=1
    return 0;
}
return 1;               // time 为空也输出 errCode=1
```

所以只发送长 `deviceId` 或 `deviceName` 时，`time` 缺失 → 函数提前返回
`errCode=1`，长度 payload 根本没进入 `strcpy(s + 2, Var)`。

## 通用修复

### 1. JS 页面请求字段 schema

`page_endpoint_analysis.scan_js_request_schemas()`：

- 扫描 `setUrl: "..."` 定位页面 submit endpoint；
- 读取同文件中 submit-like 对象字面量
  `subObj/submitData/subData/payload/params` 的 key；
- 返回 endpoint → field list。

AC20 `parental_control.js` 提取结果：

```text
/goform/saveParentControlInfo:
[deviceId, deviceName, enable, time, url_enable, urls, day, limit_type]
```

`dynamic_runner` 在 rootfs 上加载该 schema，并按 endpoint URI（含
`/goform/<tail>` fallback）传给 `adapt_chain(page_fields=...)`。

### 2. helper 名 token → 缺失前置字段

`guard_hints()` 新增 `helper_tokens`：从 guard 中调用的 helper 名提取有意义
token，过滤常见 C/library 函数和泛化动词。

C0013 chain 1 的 guard 中：

```text
set_device_name(...), compare_parentcontrol_time(a1)
```

得到 tokens：`device, name, parentcontrol, time`。

`build_requests()` 仅对满足以下全部条件的页面字段自动补 companion：

- 该字段在页面 JS schema 中；
- 不在该报告的 observed source fields 中；
- 不在当前参数中；
- 字段名包含 helper token。

对 C0013 只补了：

```text
time=00:00-00:01
```

不会自动把 `enable/url_enable/day/urls` 等无关字段硬塞进请求。

### 3. 局部验证

C0013 chain 1 在补 `time=00:00-00:01` 后：

- `deviceId=64B` → no-crash
- `deviceId=200B` → no-crash
- `deviceId=512B` → no-crash
- `deviceId=1024B` → **SIGSEGV**
- chain 1 `dynamic_crash`，函数 positive

证据：`docs/evidence/2026-12-28-ac20-c0013-time-companion/result.json`。

## 验证

- 目标测试：62 tests（`test_dynamic` + `test_page_endpoint_analysis`）
- 全量测试：**741 passed / 4 skipped**
- 6 case 完整回归：**21/22 = 95.5%**，全部 rc=0，结束后无残留 80 监听；
  详见 `docs/2026-12-28-Six-Case-Regression-Round16.md`

## 限制

- JS schema 提取目前只解析 `setUrl` 与平铺 submit 对象；
  `condition ? {...} : {...}`、嵌套对象或复杂动态构造需要后续支持。
- helper token 匹配与良性字段值是启发式候选，不是 truth；
  `time=00:00-00:01` 只是满足 `sscanf("%[^-]-%s")` 的候选值，最终仍由真实
  dynamic verdict 和 truth 评测决定。
- 仍然无法证明 AC20 受保护 handler 的认证状态：匿名、Basic `admin/admin`、
  `/login/Auth` cookie 都返回登录跳转；`form_fast_setting_wifi_set` 继续漏报。
- 无负例 truth，precision 仍为 `null`；`no-crash` 不是安全结论。

## 证据

- `docs/evidence/2026-12-28-ac20-strictblind-clean-v22/`
- `docs/evidence/2026-12-28-ac20-c0013-time-companion/result.json`
- `docs/evidence/2026-12-28-m4-evidence-validator/ac20-v22-validate.json`
- `docs/evidence/2026-12-28-m4-evidence-validator/ac20-v22-truth.json`
