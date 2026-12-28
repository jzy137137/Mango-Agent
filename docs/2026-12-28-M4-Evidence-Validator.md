# M4：动态证据 validator 与 truth-based 评测

日期：2026-12-28。长期通用化计划 M4。

## 目的

避免三类口径污染：

1. 把没有 crash row 的链写成 `dynamic_crash` / positive；
2. 在 `no-listener`、对照组崩溃、错误页等环境/入口未验证的情况下当成“没漏洞”；
3. 把 profile-assisted 或带 hints 的运行标成 profile-less blind，或在没有负例 truth 时报 precision。

## 新增模块与用法

`mango/dynamic/evidence_validator.py`（只读、纯校验）：

```bash
python -m mango.dynamic.evidence_validator validate <run_dir-or-json>
python -m mango.dynamic.evidence_validator truth <result.json> <truth.json>
python -m mango.dynamic.evidence_validator truth <result.json> <truth.json> --negatives negatives.json
```

`validate` 会做：

- **dynamic 层**：用 `dynamic_rules.chain_verdict` 重算每条链的 verdict；
  `dynamic_crash` 必须有 crash row；`dynamic_no_crash` 要求 control 为 no-crash
  且无 error-page/no-entry note；重算 counts/verdicts/positive；检查
  `external_service` 与 `one_shot` 不可同真；external service 没开
  `child_signal_monitor` 时给 warning（可能漏报子进程崩溃）。
- **pipeline 层**：校验证 positive/record 一致性、`record_count`/`positive_count`；
  校验 `profile_assisted` 与 `support_profile_used`/`runtime_profiles_used` 一致；
  校验 `auto_hints_used` 与 hints/hints_source 一致；如有 `staged.json`/`hints.json`
  则对比其中的 support_profile、runtime_profiles 和 hints 数量。
- `checked.blind_evidence` 只有在 **无 profile-assisted、无 auto hints、hints=0、
  hints_source 为空** 时才为 true；显式传入 hints 会给出“不是 no-hints blind”的 warning。
- **truth 层**：`status=positive` 不能替代动态正向 verdict（有 dynamic_verdicts 时只认
  `dynamic_crash`/`dynamic_confirmed`）；recall 只在正例 truth 上计算；precision 需要
  负例 truth，且预测必须都被正/负 truth 覆盖，否则返回 `null` 并给出原因。

## 本轮实测

### v6 clean profile-less AC20

`validate docs/evidence/2026-12-28-ac20-strictblind-clean-v6`：

- `ok=true`，无 warning
- `blind_evidence=true`
- `profile_assisted=false`，`runtime_profiles_used=0`，`auto_hints_used=false`，
  `hints_count=0`
- `record_count=11`，`positive_count=7`

`truth data/truth-ac20.json`：

- `positive_truth=19`，`tested_truth=11`，`tp=7`，`fn=4`
- `recall=0.6364`（7/11 tested）
- `precision=null`，原因 `no negative truth supplied`
- missing（对 11 个 tested truth）：`form_fast_setting_wifi_set`、
  `formsetpptpserver`、`saveparentcontrolinfo`、`setschedwifi`

### 旧 AC20 auto-batch baseline

`validate docs/evidence/2026-12-27-ac20-autobatch-v7/batch-summary.json` 返回
`ok=false`，正好抓出之前人工发现的旧口径问题：

- `formSetPPTPServer: status=positive but no dynamic_crash/dynamic_confirmed verdict`
- `setSchedWifi: status=positive but no dynamic_crash/dynamic_confirmed verdict`

所以后续旧 baseline `9/11` 不能再当严格 crash recall；严格 crash 口径仍以
`7/11` 比较。

用新的 truth CLI 对旧 baseline 重新评测（跳过 8 个 `skipped_no_queue`，只算
11 个实际动态 tested）：

- `tested_truth=11`，`tp=7`，`recall=0.6364`
- 与 v6 严格 crash recall 相同；旧 status-positive `9/11` 仍不成立

### 历史兼容性

对仓库 `docs/evidence/**/dynamic.json` 共 10 个历史 dynamic 结果做扫描：
**10/10 ok，0 warning**，validator 没有把旧的成功证据误杀。

## 测试

- 新增 `tests/test_evidence_validator.py`：13 tests（dynamic crash/no-crash、
  external child-monitor warning、pipeline blind metadata、旧 batch positive
  矛盾、truth recall/precision 口径、跳过 `skipped_no_queue`）。
- 与 `tests/test_case_runner.py`、`tests/test_dynamic_coverage.py` 一起 targeted：
  24 tests pass。
- 全量：**678 passed / 4 skipped**（`runs/unittest-round6-final-full.txt`）。

归档输出：

- `docs/evidence/2026-12-28-m4-evidence-validator/v6-validate.json`
- `docs/evidence/2026-12-28-m4-evidence-validator/v6-truth.json`
- `docs/evidence/2026-12-28-m4-evidence-validator/old-baseline-validate.json`
- `docs/evidence/2026-12-28-m4-evidence-validator/old-baseline-truth.json`

Round 7 的 v8（接入 failure-driven runtime probe 后的 strict profile-less
AC20）再次校验：

- `validate docs/evidence/2026-12-28-ac20-strictblind-clean-v8`：
  `ok=true / blind_evidence=true / 11 records / 7 positive`
- `truth`：`tested_truth=11, tp=7, recall=0.6364, precision=null`
- 归档：`v8-validate.json`、`v8-truth.json`

Round 10 的 AC20 v9（加入 accepted-adapter auth pre-requests/cookie jar 后）：

- `validate`：`ok=true / blind_evidence=true / 11 records / 7 positive`
- `truth`：`tested_truth=11, tp=7, recall=0.6364, precision=null`
- 归档：`ac20-v9-validate.json`、`ac20-v9-truth.json`

Round 12 的 M32 strict profile-less v7（probe adoption feedback 后）：

- `validate`：`ok=true / blind_evidence=true / 2 records / 1 positive`
- `truth`（`data/truth-m32.json`）：`positive_truth=3, tested_truth=2, tp=1,
  recall=0.5, precision=null`；scenario-only sub_423160 未测试
- 归档：`m32-v7-validate.json`、`m32-v7-truth.json`

Round 13 的 M32 strict profile-less v8（当前 repo 复现）：

- `validate`：`ok=true / blind_evidence=true / 2 records / 1 positive`
- `truth`：`positive_truth=3, tested_truth=2, tp=1, recall=0.5, precision=null`
- 归档：`m32-v8-validate.json`、`m32-v8-truth.json`

Round 14 的 M32 strict profile-less：

- v9（绝对短 marker）仍是 `ok=true / blind_evidence=true / 2 records / 1 positive`，
  truth `tested_truth=2, tp=1, recall=0.5, precision=null`；保留为负证据。
- v10（相对 marker + rootfs marker 搜索）：`ok=true / blind_evidence=true /
  2 records / 2 positive`；truth `tested_truth=2, tp=2, recall=1.0,
  precision=null`，`sub_419930` 已命中，scenario-only `sub_423160` 仍未测试。
- 归档：`m32-v9-validate.json`、`m32-v9-truth.json`、
  `m32-v10-validate.json`、`m32-v10-truth.json`。

Round 14 的 AC20 v10（同一 marker 搜索策略）回归：

- `validate`：`ok=true / blind_evidence=true / 11 records / 7 positive`
- `truth`：`tested_truth=11, tp=7, recall=0.6364, precision=null`
- 归档：`ac20-v10-validate.json`、`ac20-v10-truth.json`

Round 15 的 DIR-825 strict profile-less v5（proc 启动前挂载 + 登录表单线索）：

- `validate`：`ok=true / blind_evidence=true / 4 records / 1 positive`
- `truth`（`data/truth-dir825.json`）：`positive_truth=4, tested_truth=4, tp=1,
  fn=3, recall=0.25, precision=null`；命中 `sub_414134`，漏报
  `sub_413868`、`sub_413C60`、`set_basic_api`
- 归档：`dir825-v5-validate.json`、`dir825-v5-truth.json`

Round 15 回归：

- AC20 v11：`validate` `ok=true / blind_evidence=true / 11 records / 7 positive`；
  truth `tested_truth=11, tp=7, recall=0.6364, precision=null`
- M32 v11：`validate` `ok=true / blind_evidence=true / 2 records / 2 positive`；
  truth `tested_truth=2, tp=2, recall=1.0, precision=null`
- 归档：`ac20-v11-validate.json`、`ac20-v11-truth.json`、
  `m32-v11-validate.json`、`m32-v11-truth.json`

Round 16 的 DIR-825 strict profile-less v10（cmdi 别名 + companion fields +
rootfs-aware marker）：

- `validate`：`ok=true / blind_evidence=true / 4 records / 2 positive`
- `truth`（`data/truth-dir825.json`）：`positive_truth=4, tested_truth=4, tp=2,
  fn=2, recall=0.5, precision=null`；命中 `sub_413C60`、`sub_414134`
- 归档：`dir825-v10-validate.json`、`dir825-v10-truth.json`

Round 16 回归与负证据：

- AC20 v15：`ok=true / blind_evidence=true / 11 records / 7 positive`；truth
  `tested_truth=11, tp=7, recall=0.6364, precision=null`
- M32 v16：`ok=true / blind_evidence=true / 2 records / 2 positive`；truth
  `tested_truth=2, tp=2, recall=1.0, precision=null`
- M32 v15（echo marker，负证据）：`ok=true / blind_evidence=true /
  2 records / 1 positive`；truth `tested_truth=2, tp=1, recall=0.5,
  precision=null`
- 归档：`ac20-v15-validate.json`、`ac20-v15-truth.json`、
  `m32-v16-validate.json`、`m32-v16-truth.json`、
  `m32-v15-validate.json`、`m32-v15-truth.json`

Round 17 的 DIR-825 strict profile-less v11（exact-length payload + 短 marker）：

- `validate`：`ok=true / blind_evidence=true / 4 records / 3 positive`
- `truth`（`data/truth-dir825.json`）：`positive_truth=4, tested_truth=4, tp=3,
  fn=1, recall=0.75, precision=null`；新增命中 `sub_413868`
- 归档：`dir825-v11-validate.json`、`dir825-v11-truth.json`

Round 17 回归与负证据：

- M32 v17：`ok=true / blind_evidence=true / 2 records / 2 positive`；truth
  `tested_truth=2, tp=2, recall=1.0, precision=null`
- AC20 v16：模型 repair no-op，未到 dynamic；无 truth 可计算，保留为负证据
- 归档：`m32-v17-validate.json`、`m32-v17-truth.json`

Round 18 的 report 间服务重启 replay（非盲 accepted-adapter replay）：

- DIR-825 v11 replay：`validate` 返回 `ok=true`，但警告
  `pipeline metadata is missing; assisted/blind status cannot be verified`；
  `checked` 为 4 records / 3 positive；truth（`data/truth-dir825.json`）
  `tested_truth=4, tp=3, fn=1, recall=0.75, precision=null`
- AC20 v15 replay：`validate` 同样带 metadata warning；`checked` 为
  11 records / 8 positive；truth（`data/truth-ac20.json`）
  `tested_truth=11, tp=8, fn=3, recall=0.7273, precision=null`，新增
  `setSchedWifi`
- 注意：replay 结果没有 pipeline blind metadata，不能作为 blind evidence；
  归档：`dir825-v11-replay-{validate,truth}.json`、
  `ac20-v15-replay-{validate,truth}.json`

Round 20 的 DIR-825 strict profile-less v13（`set_basic_api` endpoint 推导）：

- `validate`：`ok=true / blind_evidence=true / warnings=[] /
  4 records / 4 positive`；metadata 为
  `profile_assisted=false / support_profile_used=false /
  runtime_profiles_used=0 / auto_hints_used=false / hints_count=0`
- `truth`（`data/truth-dir825.json`）：
  `positive_truth=4, tested_truth=4, tp=4, fn=0, recall=1.0,
  precision=null`
- 新增命中 `set_basic_api`：chain 16 `strcpy(v19,v16)`，
  `/send_log_email.cgi` + `dmz_ipaddr`，2048B SIGSEGV
- 归档：`dir825-v13-validate.json`、`dir825-v13-truth.json`

Round 20 的非盲 DIR-825 accepted-adapter replay：

- `validate` 返回 `ok=true`，但带
  `pipeline metadata is missing; assisted/blind status cannot be verified`
  warning；`checked` 为 4 records / 4 positive
- truth：`tested_truth=4, tp=4, recall=1.0, precision=null`
- 注意：仍不能作为 blind evidence；归档
  `dir825-round20-replay-validate.json`、
  `dir825-round20-replay-truth.json`

Round 21 的 AC20 strict profile-less v19（JS 登录线索 + 空 POST guard）：

- `validate`：`ok=true / blind_evidence=true / warnings=[] /
  11 records / 7 positive`；metadata 为
  `profile_assisted=false / support_profile_used=false /
  runtime_profiles_used=0 / auto_hints_used=false / hints_count=0`
- `truth`（`data/truth-ac20.json`）：
  `positive_truth=19, tested_truth=11, tp=7, fn=4, recall=0.6364,
  precision=null`
- v17/v18：discovery 阶段 `adapter_invalid`（模型输出截断），未到
  repair/dynamic；保留为负证据
- 归档：`ac20-v19-validate.json`、`ac20-v19-truth.json`

Round 22 的 AC20 strict profile-less v20（chain-scoped auth pre-requests）：

- `validate`：`ok=true / blind_evidence=true / warnings=[] /
  11 records / 8 positive`；metadata 为
  `profile_assisted=false / support_profile_used=false /
  runtime_profiles_used=0 / auto_hints_used=false / hints_count=0`
- `truth`（`data/truth-ac20.json`）：
  `positive_truth=19, tested_truth=11, tp=8, fn=3, recall=0.7273,
  precision=null`；新增命中 `setSchedWifi`
- 归档：`ac20-v20-validate.json`、`ac20-v20-truth.json`

Round 23 的 AC20 strict profile-less v21（guard-shaped dot payload）：

- `validate`：`ok=true / blind_evidence=true / warnings=[] /
  11 records / 9 positive`；metadata 为
  `profile_assisted=false / support_profile_used=false /
  runtime_profiles_used=0 / auto_hints_used=false / hints_count=0`
- `truth`（`data/truth-ac20.json`）：
  `positive_truth=19, tested_truth=11, tp=9, fn=2, recall=0.8182,
  precision=null`；新增命中 `formSetPPTPServer`
- 归档：`ac20-v21-validate.json`、`ac20-v21-truth.json`

Round 24 的 AC20 strict profile-less v22（JS page schema + helper 前置字段）：

- `validate`：`ok=true / blind_evidence=true / warnings=[] /
  11 records / 10 positive`；metadata 为
  `profile_assisted=false / support_profile_used=false /
  runtime_profiles_used=0 / auto_hints_used=false / hints_count=0`
- `truth`（`data/truth-ac20.json`）：
  `positive_truth=19, tested_truth=11, tp=10, fn=1, recall=0.9091,
  precision=null`；新增命中 `saveParentControlInfo`
- 归档：`ac20-v22-validate.json`、`ac20-v22-truth.json`

Round 8 的 DIR-825 strict profile-less v1/v2/v3 也通过 validator：

- v3：`ok=true / blind_evidence=true / record_count=4 / positive_count=0`
- Round 9 落地 `data/truth-dir825.json` 后，v1/v2/v3 均为
  `tested_truth=4 / tp=0 / recall=0.0 / precision=null`（无负例）；
- **注意**：`blind_evidence=true` 只校验 profile/hints 元数据，不代表 acceptance
  语义正确；v3 的登录失败 200 已被 Round 9 新 gate 拒绝。详见
  `docs/2026-12-28-DIR825-Truth-And-Acceptance-Correction.md`；
- 归档：`dir825-v{1,2,3}-validate.json`、`dir825-v{1,2,3}-truth.json`
