# AC15 guard-field / 多字段 corpus positive（Round 34）

日期：2026-12-30。Round 33 发现：AC15 `C0179-a0/formSetCfm` 的源字段-only
multi-generation corpus 在 64/200/512/1024/2048B 五个 seed 上都没有 crash，
但 `dynamic_coverage_feedback` 的 `field_guard` 阶段可以命中真实 qemu crash。
本轮把同样的 guard-field/多字段能力接入 FirmAgent corpus fuzzer，并用真实
AC15 qemu 做了开启/关闭的 A/B。

## 1. 代码改动

### `mango/dynamic/request_fuzzer.py`

- `fuzz_request` 新增可选参数 `report` 和 `guard_field_limit`（默认 0，旧调用
  行为不变）；
- 当 `guard_field_limit > 0` 且提供静态 report 时，用
  `guard_fields.field_candidates(report, parent_value, source_param=param)` 生成
  有界候选，并经 `dynamic_poc_assist.build_candidate_request` 构造请求；
- 只支持 form/query channel；缺少 report、report 为空或 channel 不支持时写入
  `guard_field_error` 并跳过，不伪造字段；
- guard 候选必须在父请求 param 之外至少包含一个字段；attempts、
  `positive_attempts` 和 corpus 条目都记录完整 `fields`、operator
  `guard_field`、parent、generation；
- guard 候选按 `(value, fields)` 去重，避免每一代重复同一个候选；
- guard 父节点的源字段变异使用独立的 `(value, fields)` 去重集，因此上一代
  补出的 guard 字段会保留到下一代源值变异，不会被全局“已尝试源值”误跳过；
- guard 候选与源字段变异共用 `max_candidates` 硬预算，crash 仍立即停止。

### `mango/dynamic/dynamic_coverage_feedback.py`

- `run_for_folder` 新增 `firmagent_guard_field_limit: int = 8`；
- 在原有 opt-in 的 `firmagent_candidates > 0` 分支中，把当前 chain 的 report
  和 guard limit 传给 `fuzz_request`；
- 进入该分支前仍会先运行已有 length/field/schema 策略，因此本轮真实 A/B 是
  直接调用 `fuzz_request` 验证新 corpus 路径，不把它冒充完整 pipeline 的新
  阶段顺序结论。

## 2. 真实 AC15 A/B

同一 AC15 rootfs 副本、host `libnvram_shim.so`/`LD_PRELOAD`、host `nvram`
asset、cfmd、真实 accepted-adapter auth pre-requests。目标为 chain 3，
`POST /goform/setcfm`，param `funcpara1`，2048B 真实 no-crash row；真实
armel qemu-user。两次都使用 `max_candidates=64`、`max_generations=3`、
`max_corpus=8`、`max_length=4096`。

```text
guard limit    base                 attempts  generations  corpus  positive  guard attempts  coverage  elapsed
0              1918 PCs, no-crash   36        [1, 2]       2       false     0               1932      86.5s
8              1918 PCs, no-crash   1         [1]          1       true      1               1959      5.4s
```

开启 guard-field 后的唯一 attempt：

```text
parent_id = 0
generation = 1
operator = guard_field
status = crash, exit = -11
pcs = 1949, new_pcs = 41
bytes = 8642340
fields:
  funcname  = save_list_data
  msgname   = PostMsgToNetctrl
  funcpara1 = 2048 个 A
  funcpara2 = AAAAA
  msgtype   = AAAAA
```

对照下 `guard_field_limit=0` 仍只走源字段变异，36 次尝试全部 no-crash；
开启后第一个 guard-field 多字段候选即进入并命中 crash。该结果说明新增的
guard-field corpus 路径在真实 qemu 下可执行且能合并为 positive，不是只在
单测中成立。

## 3. 测试

- 新增 3 个 `request_fuzzer` 测试，测试基线 885 → **888**：
  - guard-field 候选可命中 crash，并记录 `fields`/operator/generation；
  - guard 父节点的下代源值变异保留 guard 字段，且 guard 候选按 `(value,
    fields)` 去重；
  - 缺少 report、limit=0、header 等不支持 channel 时明确 fail-closed；
- 现有 coverage feedback hook 测试补充断言：report 已传入，
  `guard_field_limit=8` 已透传；
- Windows 全量：`Ran 888 tests / OK (skipped=8)`；
- VM 全量：`Ran 888 tests / OK (skipped=2)`；
  - `docs/evidence/2026-12-30-ten-hour-sprint/windows-full-tests-round34.log`
  - `docs/evidence/2026-12-30-ten-hour-sprint/vm-full-tests-round34.log`

## 4. 口径与限制

- **runtime-assisted，非 strict**：仍依赖 shim、host NVRAM/cfmd；不是
  profile-less 新固件完整验收；
- 本轮 positive 与 Round 33 `field_guard` 阶段命中的是同一类 AC15
  `formSetCfm` crash（同为 1949 PCs、+41）；这是 corpus 路径的能力验证，
  **不是新漏洞发现**，也不是新的 truth/precision 结论；
- positive 发生在 **generation 1 的 guard-field 候选**，不是源字段-only
  多代 corpus positive；多代保留 guard 字段由单测验证；
- 没有 LLM taint/PoC 闭环，没有 fresh LLM discovery/repair，没有修改
  `dynamic.json` 原 verdict；
- 真实 A/B 直接调用 `request_fuzzer.fuzz_request`；产品 hook 已透传 report
  和 guard limit，但普通 `run_for_folder` 仍会先运行已有策略，field_guard
  先命中时不会再进入 corpus 分支。

## 5. 证据

- `docs/evidence/2026-12-30-guard-field-corpus/`
  - `guard8-summary.json`、`guard8-result.json`、`guard8-run.log`
  - `guard0-summary.json`、`guard0-result.json`、`guard0-run.log`
  - `run_ac15_guard_corpus.py`
