# AC20 review 候选动态覆盖与 format-string 载荷（Round 27）

日期：2026-12-29。

## 结果

AC20 在严格盲测参数
`--no-support-profile --no-runtime-profiles --no-auto-hints` 下的完整
pipeline v28：

- accepted → `dynamic_done`
- **12 records / 11 positive**
- repair：2 rounds 后 accepted；1 次模型调用、8883 tokens、171.3s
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
  `tested_truth=12 / tp=11 / fn=1 / recall=0.9167 / precision=null`
- 新增动态测试 truth：**`fromSetWirelessRepeat`（C0004）**

v24 的 11 个已测试 truth 在 v28 中仍全部 positive；C0004 被动态验证为
`dynamic_no_crash`（2 条链、11 个载荷，包含 format-string 载荷），因此
recall 从“仅测 11 个时的 11/11”变为“测 12 个时的 11/12 = 0.9167”。
这不是原有 11 个命中回退，而是把原先未进入动态队列的 truth 纳入测试后
如实暴露的漏报。precision 仍因无负例 truth 为 `null`。

## 通用改动 1：review 候选进入动态验证

Study 对 wrapper 介导、静态尚未确认溢出的链会保留 `keep` 链，但把函数级
decision 降为 `review`（`no-confirmed-chain`），`dynamic_queue` 因此为空。
但这正是需要动态验证来确认的候选。

新增通用规则（不按固件名硬编码）：

1. `auto_batch.review_candidate(report)`：仅当函数同时满足
   - `keep.decision == "review"` 且 `keep_count > 0`；
   - 至少一条 kept 链的 source 不是配置源（`configuration_unverified`）；
   - `poc_build.endpoint_for` 能找到明确映射到该 handler 且
     `mapping_status == "found"` 的 endpoint；
2. 命中后用 `function_keep.dynamic_queue([keep], chains, limit=2,
   include_review=True)` 生成待测队列，并在 `auto_loop` /
   `dynamic_runner` 中传入 `review_queue=True`；
3. `new_firmware_runner._queued_folders` 同样纳入 review 候选，三条动态
   pipeline 入口都传递 `review_queue=True`；
4. `function_keep.dynamic_queue(..., include_review=False)` 默认行为不变，
   避免非动态消费者意外把 review 当作 confirmed keep。

AC20 中只有 C0004 `fromSetWirelessRepeat` 满足规则：

- `keep.decision=review`、`keep_count=3`、`confirmed=false`；
- endpoint `WifiExtraSet`，`handler_address=0x45d628`，
  `mapping_status=found`；
- 源 `websGetVar` 的 `wifi_chkHz` / `wl_mode` 可被 HTTP 请求控制。

同批其它 7 个未测试 truth 没有被误纳入：C0016/C0017 是
`filtered/not-form/from-handler-and-no-endpoint` 的 helper，C0006 全部链
demoted，C0014/C0015/C0018/C0019 是配置源或 demoted。

## 通用改动 2：format-string 位置的动作载荷

C0004 的静态 sink 是 `sprintf`，但 `sink_category` 是 `bof`，原载荷集只有
`A` 重复串，永远不含格式转换。Round 27 增加：

- `poc_build.source_is_format_argument(chain)`：识别 printf 族 sink 的
  format 参数位置（`printf/vprintf=0`、`sprintf/vsprintf/fprintf/syslog=1`、
  `snprintf/vsnprintf=2`），要求被污染 source 的 `argument_index` 正好等于该
  位置；
- `adapt_chain` 保留 `argument_index`；
- `build_requests` 对非命令类、非 action/multipart 的该位置链，在原有 BOF
  载荷之后追加 `FORMAT_STRING_PAYLOADS = ["%s" * 32, "%08x." * 32]`；
  保留前 5 个原有 BOF 载荷的顺序和首次崩溃行为。

C0004 chain 2（`wl_mode` → `sprintf`，`argument_index=1`）第 6 个请求实际发送
`%s` 重复 32 次（表单 URL 编码后到达 handler），结果仍为 `no-crash`；
chain 3（`wifi_chkHz`，`argument_index=2`）不是 format 位置，未追加格式载荷。
因此 C0004 的 `dynamic_no_crash` 不是“没发格式串”，而是在当前载荷预算与
两条被选链下仍未证实。

## v28 的 C0004 细节

- chain 2（`wl_mode` → `sprintf`）：6 个载荷，`A`×64/200/512/1024/2048
  加 `%s`×32，全部 `no-crash`；
- chain 3（`wifi_chkHz` → `sprintf`）：5 个 `A` 载荷，全部 `no-crash`；
- 11 个请求，服务持续响应，无 `auth-required` / `no-listener`；
- chain 1（`wifi_chkHz` → `sprintf`，`argument_index=1`，prio 0、
  `induced-sink-unverified`）在默认 limit=2 下未进入队列。

试运行 v27 曾把 review 队列上限临时提高到 3 以覆盖 chain 1：C0004 仍为
`dynamic_no_crash`（3 条链），但该轮 C0011 出现 `control=no-listener`
导致 `formSetFirewallCfg` 被记为 `dynamic_unverified`。该上限改动已回退，
最终代码与 v28 使用 limit=2。v27 不作为最终结果。

## 6 case 与全量测试

- Round 27 最终代码的 6 case 完整重跑（Round 19）为
  **21/22 = 95.5%**，6 个 `case_runner` 全部 `rc=0`，见
  `docs/2026-12-29-Six-Case-Regression-Round19.md`；
- Round 27 的两处新逻辑对现有 6 case report 集本来就不会触发：
  - 6 个 report 集中 `keep.decision=review` 且 `keep_count>0` 的函数为 0；
  - 6 个 report 集的 `dynamic_queue` 中，sink 为 printf 族且
    `argument_index` 命中 format 位置的链为 0（共扫描 87 条 queued chain）；
- 重跑结果与 Round 18 的 21/22 一致；全量测试更新为
  **753 passed / 4 skipped**。

## 限制

- 只新增 1 个 truth 进入动态测试；truth19 仍有 7 个函数未测试；
- C0004 的 `dynamic_no_crash` 只表示当前 2 条链、11 个载荷未证实崩溃，
  不等于安全；没有负例 truth，precision 仍为 `null`；
- helper 型 truth（C0016/C0017）缺少直接 endpoint，需要后续做通用的
  caller→handler endpoint 传播；C0006/C0014/C0015/C0018/C0019 仍受
  demoted/config 源限制；
- blind metadata 通过只说明未用 profile/hints，不等于外部独立复现。

## 证据

- `docs/evidence/2026-12-29-ac20-review-candidate-v28/`
  - `result.json`、`accepted-adapter.json`、`validate.json`、`truth.json`
  - `pipeline.log`
  - `remote-dynamic/C0004/dynamic.json`、`dynamic.md`
  - `remote-dynamic/C0011/dynamic.json`、`dynamic.md`
  - `full-test.log`
