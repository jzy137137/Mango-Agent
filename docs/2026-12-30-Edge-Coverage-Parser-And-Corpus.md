# FirmAgent edge coverage：真实 QEMU trace 解析与 corpus 保留

日期：2026-12-30。此前 `dynamic_coverage` 只保留 unique basic-block PCs，
corpus fuzzer 和 coverage feedback 也都以“新增 PC”作为唯一覆盖增量。
本轮补上基于 QEMU exec trace 的连续 PC 转换（edge/transition）信号，并让
edge-only 新覆盖也能保留 corpus 父节点。

## 1. 实现

### `mango/dynamic/dynamic_coverage.py`

- 新增 `TRACE_RE` 和 `parse_edges(text)`；
- 按 `Trace <n>:` 流分组提取连续 PC 转换，避免多线程 trace 产生跨线程边；
- 连续相同 PC 不产生边，self-loop 不计为新分支；
- trace 行没有 `Trace <n>` 时仍回退到原有 PC 正则；
- `collect_for_request` 返回新增字段：

```text
edges : set[(prev_pc, pc)]
```

- 原有 `pcs`、dfilter、pre-request/cookie 重放和 verdict 行为不变；这只新增
  coverage 信息，不改变请求判定。

### `mango/dynamic/request_fuzzer.py`

- `fuzz_request` 新增 `initial_edges=None`；
- 维护 PC 与 edge 两套已见集合，base/attempt/corpus 都记录：
  - `edges`
  - `new_edges`
  - `edge_coverage_total`
  - `new_edge_coverage`
- 只要候选产生 **新 PC 或新 edge**，就可以进入下一代 corpus；
- guard-field 和 source-value 两类 mutation 都使用同一 edge 逻辑；
- base crash 路径也会记录 base edges 和 edge totals；
- 原有 PC-only callers（fake collect 不返回 edges）行为不变。

### `mango/dynamic/dynamic_coverage_feedback.py`

- `run_for_folder` 在 base、field、schema、length 阶段维护 `seen_edges`；
- 每阶段 mutation 记录 `edges`/`new_edges`；length 阶段在只有新 edge 时也
  可以继续尝试；
- 进入 FirmAgent corpus hook 时把当前 `seen_edges` 作为 `initial_edges`
  传入 fuzzer，避免重复计算已有边；
- `input_dependency_signal` 增加 `new_edges_observed`、`max_new_edges`，
  并将 edge delta 纳入 differential-coverage 的 `input_dependent` 信号。

## 2. 真实 trace 验证

在 VM 上用 AC15 rootfs 和静态 ARM `/bin/true` 生成真实 QEMU
`-d exec,nochain` trace：

```text
trace bytes = 42,873,201
lines = 680,527
unique PCs = 732
unique edges = 893
parse elapsed = 2.88s
```

样本 trace 行：

```text
Trace 0: 0x7f25880000c0 [00000480/3fff2930/00000480/00000200]
Trace 0: 0x7f25880001c0 [00000480/3fff5bb4/00000480/00000200]
```

真实结果见
`docs/evidence/2026-12-30-edge-coverage/real-trace-summary.json`。该 trace
仅用于验证解析器和 edge 提取，不是固件服务或漏洞结论；42MB trace 在归档
summary 后已清理。

## 3. 真实 AC15 edge corpus

重建 AC15 `C0179-a0/formSetCfm` workspace，使用真实 2048B no-crash row、
认证 pre-requests、cfmd + shim，运行 `fuzz_request(guard_field_limit=8)`：

```text
base:  pcs=1918  edges=2794  status=ok
guard-field crash:
       pcs=1949  new_pcs=41
       edges=2844  new_edges=71
       exit=-11  status=crash
edge_coverage_total = 2865
new_edge_coverage = 2865（base 2794 + 新增 71）
positive = true
elapsed = 5.4s
```

这与 Round 34 的 guard-field crash 是同一个真实 crash（同为 1949 PCs、
exit=-11），但本轮额外验证了 edge 增量：base 到 crash 路径新增 71 条
transition。它是 coverage 证据，**不是新的漏洞发现**，也不改变 truth/
precision；AC15 仍是 runtime-assisted、非 strict。

## 4. 测试

新增 3 个测试，测试基线 897 → **900**：

- `test_parse_edges_groups_transitions_by_trace_stream`：按 `Trace` 流分组、
  跳过 self-loop、不产生跨线程边；
- `test_edge_only_new_coverage_becomes_corpus_parent`：PC 不新增但 edge 新增
  的候选仍进入 corpus，base/attempt/corpus 的 edge 计数正确；
- `test_input_dependency_signal_counts_edge_delta`：edge delta 进入
  input-dependency 信号并计算 max_new_edges；
- 现有 coverage feedback hook 测试补充断言：`initial_edges` 被传入 fuzzer。

- Windows 全量：`Ran 900 tests / OK (skipped=8)`；
- VM 全量：`Ran 900 tests / OK (skipped=2)`；
  - `docs/evidence/2026-12-30-ten-hour-sprint/windows-full-tests-round37.log`
  - `docs/evidence/2026-12-30-ten-hour-sprint/vm-full-tests-round37.log`

## 5. 口径与限制

- edge 是“QEMU exec trace 中同一 `Trace` 流的连续 guest PC 转换”，不是
  QEMU `-d exec` 的完整 branch/edge table，也不是 compiler edge coverage；
- 受 `dfilter` 限制，跨过滤范围或跨 trace 流的连接不会形成边；重复
  self-loop 被跳过，因此 edge 数不能直接与编译器 edge coverage 对比；
- coverage/edge delta 是输入敏感性 proxy，不是 taint proof，不能证明字段到达
  sink；
- 真实 AC15 运行仍依赖 shim/NVRAM/cfmd 和复用 adapter，非 strict；没有
  LLM taint/PoC 闭环或新 truth 结论。

## 6. 证据

- `docs/evidence/2026-12-30-edge-coverage/real-trace-summary.json`
- `docs/evidence/2026-12-30-edge-coverage/real-trace-run.log`
- `docs/evidence/2026-12-30-edge-coverage/ac15-guard-edge-summary.json`
- `docs/evidence/2026-12-30-edge-coverage/ac15-guard-edge-result.json`
- `docs/evidence/2026-12-30-edge-coverage/ac15-guard-edge-run.log`
- 脚本：
  `docs/evidence/2026-12-30-edge-coverage/measure_real_trace.py`、
  `docs/evidence/2026-12-30-edge-coverage/run_ac15_edge_corpus.py`
