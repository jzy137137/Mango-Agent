# DIR-825 truth 评测与 acceptance 口径更正（Round 9）

> **Round 15 update**：DIR-825 v5 在加入 AdapterExecutor 启动前 proc 挂载与
> 登录表单 base64 线索后，strict profile-less 首次 accepted→dynamic：
> 4 records / 1 positive，truth tested 4 / tp 1 / recall 0.25。详见
> [proc 挂载与登录表单线索](2026-12-28-DIR825-Proc-Mount-And-Login-Hints.md)。

> **Round 16 update**：DIR-825 strict profile-less v10 已达到 4 records /
> 2 positive，truth tested 4 / tp 2 / recall 0.5；剩余 `sub_413868`（8B）和
> `set_basic_api`（跨 report 服务死亡）。见
> [Round 16 文档](2026-12-28-DIR825-Truth-Recall-2of4-And-Repair-Fallbacks.md)。

日期：2026-12-28。

## 1. truth-dir825 落地

Round 8 的 DIR-825 strict profile-less v1/v2/v3 只报了 discovery，当时仓库没有
truth 文件。但 `docs/2026-12-24-DIR825-2.10-第二轮深挖与动态复验.md` 已给出
4 个 report-backed 已知正例函数，且每个都有 live 证据（app 内 auth-key harness +
admin 登录复现）：

| 函数 | CVE |
|---|---|
| sub_413868 | CVE-2024-57595 |
| sub_413C60 | CVE-2020-10213 |
| sub_414134 | CVE-2019-9122 / CVE-2020-10214 |
| set_basic_api | CVE-2025-10666 |

本轮新增 `data/truth-dir825.json`（4 个正例函数；无完整负例集）。

## 2. truth-based 评测结果

对 Round 8 的 v1/v2/v3 结果分别运行：

```bash
python -m mango.dynamic.evidence_validator truth \
  docs/evidence/2026-12-28-dir825-strictblind-v3/result.json \
  data/truth-dir825.json
```

三次结果一致：

- `positive_truth=4`
- `tested_truth=4`
- `tp=0`
- `fn=4`
- **`recall=0.0`（0/4）**
- `precision=null`，原因 `no negative truth supplied`

remote reports 的 4 条 `dynamic.json` 都是 `dynamic_no_crash`，动态请求行的
`resp_len` 有多条为 0。已知 DIR-825 漏洞的 live 证明需要 admin 登录 + 运行时
auth-key harness；新 pipeline 的动态阶段没有复现这些前置条件。因此这是
**真实 false negative**，不是“固件没有漏洞”。

## 3. v3 的 accepted 是弱 acceptance 假接受

v3 旧自动 acceptance 是 `http_status 200`，且 `evaluate_acceptance` 对
`http_status` 检查历史中任意一次 HTTP 响应。v3 的 POST `/login.cgi` 实际返回：

```html
<html><head><script>function redirect(){ document.location.href = 'login.asp';}
</script></head><script>redirect();</script></html>
```

状态虽为 200，但只是跳回登录页，**没有认证成功**。旧 gate 却把它当成
accepted，随后动态阶段把 4 条请求的 no-crash 记成 `dynamic_no_crash`。

因此 Round 8 的 DIR-825 v3 **不能算作第二台 clean accepted→dynamic 成功**；
AC20 v8 仍是目前唯一严格 profile-less 的成功案例。DIR-825 现在是很有价值的
heldout truth / 失败靶子。

## 4. 新 acceptance 语义

`adapter_executor.evaluate_acceptance` 新增：

- `http_last_status`：只看最后一次 HTTP 响应的状态
- `http_last_body_not_contains`：最后一次响应 body 不能含指定文本

`new_firmware_pipeline.derive_acceptance` 现在自动生成：

```json
[{"kind":"http_last_status","status":200}]
```

若 adapter 有多个 HTTP 请求，且首个 HTTP 路径/动作名包含
`login/logon/signin/auth`，再加：

```json
{"kind":"http_last_body_not_contains","text":"<first path without leading />"}
```

对 v3 accepted history 离线复算新 gate：

- `http_last_status(200)` → true
- `http_last_body_not_contains("login.asp")` → false
- 总结果 `passed=false`

归档：`docs/evidence/2026-12-28-dir825-strictblind-v3/acceptance-gate-replay.json`。

## 5. 重跑 DIR-825 v4（强 gate）

用 clean rootfs d 重跑 strict profile-less v4：

- attempt1：preflight_failed（`/usr/sbin/httpd` 不存在）
- attempt2：start_http_service step_failed（`/sbin/httpd` qemu 子进程 SIGSEGV）
- 随后 duplicate adapter，stage=`runtime_repair_failed`，**没有到 dynamic**

本轮没有把它当成通过；v4 是一个没有到达 acceptance 的 negative run。加固
gate 对旧 v3 history 的离线复算已确认会拒绝 login.asp 的 200 响应，同时 v4
暴露了模型修复仍不稳定。v4 证据：
`docs/evidence/2026-12-28-dir825-strictblind-v4/`。

## 6. 验证

- full suite：**690 passed / 4 skipped**
  （`runs/unittest-round9-acceptance-truth-full.txt`）
- acceptance targeted：33 tests pass
- 新的 acceptance check 单测：
  - `test_last_http_acceptance_rejects_old_response_and_login_redirect`
  - `test_acceptance_guards_login_redirect_after_auth_flow`
- truth 归档：
  - `docs/evidence/2026-12-28-m4-evidence-validator/dir825-v{1,2,3}-truth.json`

## 7. 结论

- DIR-825 v1/v2/v3 truth recall = **0/4**；precision 不可算。
- v3 的 accepted 是登录失败被弱 gate 误接受；不计入成功案例。
- 自动 acceptance 已加固为最后一次 HTTP 响应 + 登录保护。
- AC20 v8 仍是唯一严格 profile-less 的 accepted→dynamic 成功。
- 要继续提升 DIR-825 查全，需要通用的认证会话/运行时 auth-key 前置条件处理，
  而不是把 0 个 positive 包装成“无漏洞”。
