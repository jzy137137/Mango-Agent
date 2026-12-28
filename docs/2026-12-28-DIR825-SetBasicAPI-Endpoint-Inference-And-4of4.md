# DIR-825 strict-blind v13：`set_basic_api` 4/4（Round 20）

日期：2026-12-28。

## 结果

`--no-support-profile --no-runtime-profiles --no-auto-hints` 的 DIR-825
Rev.B 2.10WWB01 完整 pipeline v13：

- accepted → `dynamic_done`
- **4 records / 4 positive**
- pipeline metadata：
  `profile_assisted=false / support_profile_used=false /
  runtime_profiles_used=0 / auto_hints_used=false / hints=0`
- repair：3 次 attempt，最终 accepted；calls=2，total_tokens=16551，elapsed=110.2s
- truth（`data/truth-dir825.json`）：
  `tested_truth=4 / tp=4 / fn=0 / recall=1.0 / precision=null`
- `evidence_validator validate`：`ok=true / warnings=[] /
  blind_evidence=true`

| function | positive chain | verdict |
|---|---|---|
| `sub_413868` | chain 1 | `dynamic_confirmed`（8B exact-length payload） |
| `sub_413C60` | chain 3 | `dynamic_confirmed` |
| `sub_414134` | chain 2 | `dynamic_crash` |
| `set_basic_api` | chain 16 | `dynamic_crash` |

`set_basic_api` 的实际动态证据：

- endpoint：`/send_log_email.cgi`
- 参数：`dmz_ipaddr`
- payload：64 / 200 / 512 / 1024B 都 no-crash；**2048B → SIGSEGV**
- `dynamic_queue` 重排后 chain 16 是 `strcpy(v19, v16)`，目标
  `v19[1024]` 为栈数组；chain 7 是 WEP helper 分支（目标容量未知），
  crash 后它的第二条链为 `dynamic_unverified`，不能算 no-crash。

证据：`docs/evidence/2026-12-28-dir825-strictblind-v13/`（含 `result.json`、
`accepted-adapter.json`、`validate.json`、`truth.json`、`remote-dynamic/`）。

## 为什么之前漏 `set_basic_api`

旧报告的 `dynamic_queue` 只有 **chain 7 / 8**，但该函数实际保留链包括
**7 / 8 / 9 / 16**。根因是队列去重键：

```python
(sink.api, source_param, argument_index)
```

`set_basic_api` 里 WEP helper 的 `strcpy(nvram_wepkey_value, ...)` 与直接
栈拷贝 `strcpy(v19, v16)` 恰好有相同的 `(strcpy, 空 source_param, 1)`，
于是去重时 WEP 链遮住了目标容量已知的 1024B 栈链。此前把问题归为
“缺 `/apply.cgi` 映射”并不完整；字段表/WEP 长值实验也验证了只补 endpoint
仍不会触发：WEP 长值会在转换路径被截断，且该分支不是 1024B 栈拷贝。

## 通用修复

1. `function_keep._chain_priority`
   - 任何已知 destination capacity 都给 `bounded-destination` 优先级
     （≤256B 仍保留 `small-destination`）。
   - 去重键加入 destination name 与 capacity：
     `(api, source_param, argument_index, destination, capacity)`。
   - 同一函数的不同汇点不再互相吞掉。
2. `dynamic_runner._queue_chains`
   - 对旧报告，如果保留链里存在未在 `dynamic_queue` 中的已知容量目标，
     用修复后的 `function_keep.dynamic_queue` 在原有预算内重排。
   - 已在队列中的正常报告不改顺序，避免破坏既有 case。
3. 新模块 `mango/analysis/route_callers.py`
   - IDA-free 结构化路由表扫描（复用 `m2_routes.ELFImage`）。
   - 对 MIPS32 路由 handler 做控制流遍历，跟踪 `$t9` 的 GOT 指针加载，
     命中 `jal`/`jalr`/尾跳调用目标函数时返回 endpoint 候选。
   - 用下一个已注册 handler 地址作为函数边界，避免相邻函数假阳性。
4. `dynamic_runner` endpoint fallback
   - 报告没有直接 endpoint 映射时，使用 route-caller 推导。
   - 按 endpoint 的静态表单数量排序（更少的页面控件优先）；DIR-825 中
     `/send_log_email.cgi` 1 个表单、`/apply.cgi` 82 个，选择前者，
     避免依赖 `page_type=normal` 等 dispatcher 状态。
5. `poc_build.guard_field_candidates` / `infer_source_param`
   - 匿名 `get_cgi(*v12)` 没有直接参数字面量时，先使用 endpoint 页面字段，
     再从 guard 的**多字段条件块**提取字段名；单个值/格式串/前缀后缀片段
     不作为优先候选。
   - DIR-825 的这些 guard 候选是
     `dmz_ipaddr, remote_http_management_ipaddr_range, wan_pptp_server_ip,
     wan_l2tp_server_ip`，第一条为 `dmz_ipaddr`。
   - 实际验证：`/send_log_email.cgi` + `dmz_ipaddr=2048B` 的请求到达
     `set_basic_api` 并 SIGSEGV。

没有按固件名或函数名写特判；决定来自 ELF 路由表、GOT 调用关系、guard
字符串结构和页面表单数量。

## 非盲 accepted-adapter replay

同一份修复还用 Round 18 的 accepted adapter 在全新 rootfs 上做了一次
非盲 replay：

- 4 records / 4 positive，111.8s
- `sub_413868`、`sub_413C60`、`sub_414134` 保持；新增 `set_basic_api`
  （chain 16 `dynamic_crash`，`/send_log_email.cgi` + `dmz_ipaddr`）
- `service_restarts` 一次（before `41b6b0`，executed）
- truth：`tested_truth=4 / tp=4 / recall=1.0 / precision=null`
- 该 replay 的 `validate` 带
  `pipeline metadata is missing; assisted/blind status cannot be verified`
  warning，**不作为 blind evidence**；strict blind 以 v13 为准。
- 证据：`docs/evidence/2026-12-28-dir825-round20-accepted-replay/`

单函数、原始报告（endpoints 为空、旧 queue [7,8]）的实验结果：
`docs/evidence/2026-12-28-dir825-setbasic-api-endpoint-inference/`；
chain16 `/send_log_email.cgi` + `dmz_ipaddr` 2048B `dynamic_crash`，
chain7 `dynamic_no_crash`，函数级 positive。

## 验证

- 全量测试：**728 passed / 4 skipped**
- 6 case 回归：见
  `docs/2026-12-28-Six-Case-Regression-Round12.md`：**21/22 = 95.5%**，
  全部 rc=0，结束后无残留 80 监听
- 无负例 truth，因此 precision 仍为 `null`

## 限制

- route-caller 反向调用扫描目前只实现 32 位 MIPS；其他架构保守返回空，
  不会猜测 endpoint。
- endpoint/参数推导只是可审计的候选证据，仍必须经过真实动态请求和
  verdict；`no-crash` 不等于安全。
- guard 字段候选是启发式排序；若页面字段、guard 结构和动态路径都不匹配，
  应保留 `no_positive` / `dynamic_unverified`，不能报成功。
