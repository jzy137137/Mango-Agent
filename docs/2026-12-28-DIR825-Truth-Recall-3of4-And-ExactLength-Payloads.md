# DIR-825 truth 3/4 与精确长度 payload（Round 17）

> **Round 18 update**：report 间自动重启已加入；accepted-adapter replay
> 中 `set_basic_api` 从 `dynamic_unverified / no-listener` 变为真实
> `dynamic_no_crash`，DIR-825 仍为 3/4。本文保留 Round 17 的 exact-length
> payload 结果。

> **Round 20 update**：`set_basic_api` 的 1024B 栈拷贝链此前被
> `dynamic_queue` 去重合并而丢失；修复后 strict-profile-less v13 与
> accepted-adapter replay 均为 **4/4 / recall 1.0 / precision null**。
> 当前结果见 `docs/2026-12-28-DIR825-SetBasicAPI-Endpoint-Inference-And-4of4.md`。

日期：2026-12-28。

## 结果

- DIR-825 strict profile-less v11：
  - **accepted → dynamic_done，4 records / 3 positive**
  - metadata 全 blind；validator `ok=true / blind_evidence=true`
  - truth（`data/truth-dir825.json`）：`tested_truth=4 / tp=3 / fn=1 /
    recall=0.75 / precision=null`
  - 命中：`sub_413868`（dynamic_confirmed）、`sub_413C60`
    （dynamic_confirmed）、`sub_414134`（dynamic_crash）
  - 剩余漏报：`set_basic_api`
- M32 strict profile-less v17（回归）：
  - 2 records / 2 positive / truth 2/2 tested / recall 1.0 / precision null
- AC20：
  - v15（Round 16 同动态代码）11 records / 7 positive / truth 7/11
  - v16 当前代码回归停在 repair：模型生成 `POST /login.html` 空 body，
    随后 repair no-op；未到 dynamic，保留为负运行。
- 全量测试：**720 passed / 4 skipped**
- 6 case 最近一次完整回归仍是 Round 10 的 **21/22**；本轮未重跑 case_runner。

## `sub_413868` 的 8 字节约束

该链 guard 明确存在：

```c
if ( v4 && strlen(v4) == 8 )
{
    sprintf(v22, "wpatalk ath0 'configme pin=%s clean' ...", v4);
}
...
system(v22);
```

因此 payload 必须恰好 8 字节，且会插入单引号包裹的 `%s`。历史 live proof
使用 `';ls>x #`。本轮实现了一般的 exact-length command payload：

1. `poc_build.guard_hints()` 从 guard 提取：
   - `exact_length`：`strlen(...) == N` 的唯一 N；
   - `single_quoted`：单引号中包含 `%s` 的格式串。
2. rootfs 可能缺少 `touch`；短 payload 使用 POSIX shell 内建和重定向：
   ```text
   ';:>MARKER;#
   ```
   `:>` 由 shell 内建完成，不需要外部命令。
3. 为满足 8 字节，新增 2 字符短 marker：
   - `new_firmware_runner._short_dynamic_marker()` 从函数哈希产生候选；
   - 先扫描 rootfs 中的 2 字符 basename 并避开；
   - 通过 `dynamic_kwargs["short_check"]` 传入动态阶段。
4. `poc_build.build_requests(..., short_marker=...)` 在 exact length >= 8 且
   single_quoted 时，把短 payload 放到候选列表最前；长度超过 8 时在 `#`
   后用空格补齐（注释内）。
5. `dynamic_runner`：
   - 校验 `short_check` 是短 bare filename；
   - 每次请求前删除正常 marker 和短 marker；
   - 请求后用 `_wait_any_named_effect()` 同时搜索两类 marker；
   - `measurements.short_check` 和 `req.short_marker` 记录审计信息。

DIR-825 v11 命中证据：

- `sub_413868` chain 1：`sink_category=ci`
- value=`';:>qc;#`，长度 **8**
- `short_marker=qc`
- `status=exec-confirmed`；`effect=''`（`:>` 创建的是空 marker 文件，目标
  文件存在即证明命令执行）
- `measurements.check_search=true / short_check=qc / cmd=echo x>...`

## 剩余 `set_basic_api`

report 中 `set_basic_api` 的 `endpoints=[]`、`source_param=""`；动态阶段只能
猜 `/goform/set_basic_api` + `input`，而历史 live proof 使用
`/apply.cgi` + `countdown_time` / `hostname`。同时前一个 `sub_414134`
crash 后服务死亡，导致 `set_basic_api` 链仍是 `dynamic_unverified /
no-listener`。

下一步需要：

- report 间服务自动重启/隔离；
- 从 `ui_to_nvram`/callback 表或页面表单把该 handler 映射到 `/apply.cgi`；
- 只有在真实请求、crash/marker 证据成立后，才把 `set_basic_api` 计入 positive。

## AC20 模型波动

AC20 的登录是 JS 驱动：

- `login.html` 的 form 没有 action/name；
- `login.js` 用 AJAX 向 `/login/Auth` 提交，密码使用 `hex_md5`；
- 当前静态 `<form>` 提取返回空 `login_form_hints`。

AC20 v15 成功路径是模型生成 `GET /login.html` 后 `GET /`（Basic admin/admin）。
AC20 v16 失败路径是 `POST /login.html` 空 body，handler 超时，随后模型
repair no-op。需要在下一轮提取 JS AJAX 登录 endpoint/哈希，并确定性拒绝
空 POST 登录验证。

## 证据

- DIR-825 v11：
  - `docs/evidence/2026-12-28-dir825-strictblind-v11/`
  - `docs/evidence/2026-12-28-dir825-strictblind-v11/remote-dynamic/`
  - `docs/evidence/2026-12-28-m4-evidence-validator/dir825-v11-validate.json`
  - `docs/evidence/2026-12-28-m4-evidence-validator/dir825-v11-truth.json`
- M32 v17：
  - `docs/evidence/2026-12-28-m32-strictblind-v17/`
  - `docs/evidence/2026-12-28-m32-strictblind-v17/remote-dynamic/`
  - `docs/evidence/2026-12-28-m4-evidence-validator/m32-v17-validate.json`
  - `docs/evidence/2026-12-28-m4-evidence-validator/m32-v17-truth.json`
- AC20 v16 负运行：
  - `docs/evidence/2026-12-28-ac20-strictblind-clean-v16-negative/`

## 边界

- truth 只有 4 个 report-backed 正例：tested=4，tp=3，**仍有 1 个漏报**。
- 无负例 truth，`precision=null`，不是 1.0。
- `dynamic_unverified`/failure/no-op repair 不计 positive，也不称为“安全”。
