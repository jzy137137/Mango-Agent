# AC20 guard-shaped payload 与 strict-blind 9/11（Round 23）

日期：2026-12-28。

## 结果

AC20 在严格盲测参数
`--no-support-profile --no-runtime-profiles --no-auto-hints` 下的完整
pipeline v21：

- accepted → `dynamic_done`
- **11 records / 9 positive**
- repair：2 rounds 后 accepted；1 次模型调用、9370 tokens、165.5s
- 9 次 report 间崩溃服务重启全部成功
- pipeline metadata：
  - `profile_assisted=false`
  - `support_profile_used=false`
  - `runtime_profiles_used=0`
  - `auto_hints_used=false`
  - `hints_count=0`
- `evidence_validator validate`：`ok=true / warnings=[] /
  blind_evidence=true`
- truth（`data/truth-ac20.json`）：
  `tested_truth=11 / tp=9 / fn=2 / recall=0.8182 / precision=null`

本轮新增命中 **`formSetPPTPServer`**。剩余漏报只有：

- `form_fast_setting_wifi_set`（受保护 handler，真实认证语义尚未解决）
- `saveParentControlInfo`（当前请求返回 `{"errCode":1}`，字段/前置校验问题）

证据：`docs/evidence/2026-12-28-ac20-strictblind-clean-v21/`（含
`result.json`、`accepted-adapter.json`、`validate.json`、`truth.json`、
`remote-dynamic/`）。

## 为什么 C0002 之前不 crash

`formSetPPTPServer` 的 guard：

```c
if ( !*s || !*v2 )
    return 1;
if ( sscanf(s, "%[^.].%[^.].%[^.].%s", v10, v11, v12, &v12[8]) != 4
  || sscanf(v2, "%[^.].%[^.].%[^.].%s", &v12[16], &v12[24],
            &v12[32], v13) != 4 )
    return 1;
```

其中 `s = websGetVar(..., "startIp", ...)`、`v2 = websGetVar(..., "endIp", ...)`。
旧请求有两个问题：

1. 只发送 `startIp`，`endIp` 缺失，`!*v2` 可能直接返回；
2. chain 的 `sink_category=fmt`，payload 是 `%08x.` 重复串；即使带点，
   每段只有约 6 字节，也没有触发 v10/v11/v12 或后续 `sprintf(v6, ...)`
   的长组件溢出。

## 通用修复

### 1. 函数级请求字段收集

`poc_build.function_request_fields(chains)` 从同一函数的 source arguments 收集
所有 request field 字面量。对 C0002 得到：

```text
["startIp", "endIp"]
```

`dynamic_runner` 把它传入 `adapt_chain(function_fields=...)`，供后续形状和
companion 使用。

### 2. 识别 delimited sscanf guard

`guard_hints()` 新增 `delimited` 提示：识别形如
`"%[^.].%[^.].%[^.].%s"` 的 sscanf 格式，提取：

- `segments`：4
- `separator`："."
- `format` 与 evidence

只对 sscanf 的 `%[^X]` 格式提取，避免把 `sprintf(v6, "%s.%s.%s.%s")`
误判成验证 guard。

### 3. 按 guard 形状生成 payload

`delimited_payloads()` 对非命令注入链生成默认长度
64 / 200 / 512 / 1024 / 2048 的 payload：

- 按 `separator` 分成 `segments` 段；
- 每发选择一个分段放长组件，长度随 payload 递增；
- 长组件位置轮换到第 1/2/3/4 段，覆盖 v10/v11/v12/末尾 `%s` 等解析目的地；
- 每发都满足 guard 要求的四段点分格式。

局部实测 C0002：

- `startIp` 64B（长段在第一段）→ no-crash；
- `startIp` 200B（长段在第二段）→ **SIGSEGV**；
- chain 2 `dynamic_crash`，函数 positive。

### 4. 自动补充 sibling 字段

当当前参数属于函数字段集合，且 guard 有 delimited 提示时，自动将其他
sibling 字段加入 form companion（若尚未存在），值使用与 guard 分段数匹配
的良性格式：

- C0002 中 `startIp` 为长 payload；
- 自动补 `endIp=1.1.1.1`；
- 请求体同时包含两项，guard 的两次 sscanf 都能进入。

证据：`docs/evidence/2026-12-28-ac20-c0002-guard-shaped/result.json`。

## 验证

- 目标测试：59 tests（`tests.test_dynamic`）
- 全量测试：**739 passed / 4 skipped**
- 6 case 完整回归：**21/22 = 95.5%**，全部 rc=0，结束后无残留 80 监听；
  详见 `docs/2026-12-28-Six-Case-Regression-Round15.md`

## 限制

- delimited hint 目前只识别 `%[^X]` 形式，不覆盖 `%d.%d.%d.%d` 等纯数值格式。
- sibling 自动补值只对存在 delimited guard 的函数启用，且仅在当前参数属于
  observed function fields 时生效；更复杂的字段关系仍需后续分析。
- `form_fast_setting_wifi_set` 仍未解决：受保护 handler 对匿名、Basic
  `admin/admin`、`/login/Auth` cookie 都返回登录跳转；真实凭据/会话语义未证明。
- `saveParentControlInfo` 仍返回 `errCode=1`，需要分析必需字段与前置状态。
- 无负例 truth，precision 仍为 `null`；`no-crash` 不是安全结论。

## 证据

- `docs/evidence/2026-12-28-ac20-strictblind-clean-v21/`
- `docs/evidence/2026-12-28-ac20-c0002-guard-shaped/result.json`
- `docs/evidence/2026-12-28-m4-evidence-validator/ac20-v21-validate.json`
- `docs/evidence/2026-12-28-m4-evidence-validator/ac20-v21-truth.json`
