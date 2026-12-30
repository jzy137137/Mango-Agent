# AC15：corpus seed 搜索与 field-guard coverage positive 复验

日期：2026-12-30。基于已经跑通的 AC15 `C0179-a0/formSetCfm` multi-generation
corpus，本轮做两件事：

1. 以 64/200/512/1024/2048B 五个真实 no-crash row 搜索 corpus positive；
2. 用最终代码重新运行 `dynamic_coverage_feedback.run_for_folder`，复验
   `field_guard` 阶段是否能命中真实 qemu crash。

## 1. 多代 corpus seed 搜索（负向）

环境与 Round 27 的 multi-generation corpus 相同：AC15 rootfs 副本、
`libnvram_shim.so` + `nvram`、cfmd（`LD_PRELOAD=/lib/libnvram_shim.so`）
以及真实 accepted-adapter auth pre-requests。每个 seed 的真实
`fuzz_request` 配置为 `max_candidates=64`、`max_generations=3`、
`max_corpus=8`、`max_length=4096`。

```text
seed    positive  attempts  generations  corpus  elapsed
64      false     38        [1,2]        3       92.1s
200     false     38        [1,2]        3       91.5s
512     false     38        [1,2]        3       91.4s
1024    false     37        [1,2]        3       89.2s
2048    false     36        [1,2]        2       86.9s
result = NO_CORPUS_POSITIVE
```

结论：仅对 `funcpara1` 的源字段值做 multi-generation coverage mutation，
在本轮 5 个 seed 下都没有产生 crash/positive。该负向结果与历史
`dynamic_coverage_feedback` 证据并不矛盾：真正命中 crash 的是后续的
guard-field 变异阶段，而不是源字段 corpus 阶段。

## 2. 最终代码 coverage feedback 复验（真实 positive）

在同一 AC15 workspace 上调用 `dynamic_coverage_feedback.run_for_folder`：

```text
only = formSetCfm
base = 2048B
dfilter = 0x8000..0xefce0
include_known_positive = true
firmagent_candidates = 0
```

结果：

```text
chain 3:
  base: pcs=1918, status=ok
  field guard ['funcname','funcpara1','funcpara2','msgname','msgtype']:
    pcs=1949, new=41, status=crash, positive=true
chain 4: 同样由 field guard 命中 crash, positive=true
positive_chains = [chain 3, chain 4]
elapsed_s = 10.0
coverage-feedback.json = 已写入
```

这说明最终代码的 coverage feedback 仍能在真实 qemu 中复现既有 field-guard
crash positive；它不是 multi-generation corpus positive，但证明 coverage
positive 不是旧代码/旧环境残留。

## 口径与限制

- runtime-assisted：AC15 仍使用 shim/NVRAM/cfmd；不是 strict profile-less；
- 两个 positive 是 coverage feedback 的 field-guard 阶段命中，不是新
  multi-generation corpus 命中；
- 仍是 discovery/coverage verdict，不改变 truth 计算，不计算 precision；本轮
  没有 LLM taint/PoC 闭环；
- Round 34 已把 guard-field/多字段 mutation 接入 corpus fuzzer 并在真实
  AC15 上取得 generation 1 positive；字段来源与 `fields` 证据保存在
  attempts/corpus 中，详见
  `docs/2026-12-30-AC15-Guard-Field-Corpus-Positive.md`。

## 证据

- `docs/evidence/2026-12-30-ac15-corpus-search/`
  - `setup_ac15_search.sh`、`search_ac15_seeds.sh`
  - `ac15-corpus-search.log`
  - 每个 seed 的 `ac15-search-<seed>-summary.json` 与 `-result.json`
  - `run_ac15_coverage_feedback.py`、`coverage-summary.json`
  - `coverage-feedback.json`、`coverage-run.log`
