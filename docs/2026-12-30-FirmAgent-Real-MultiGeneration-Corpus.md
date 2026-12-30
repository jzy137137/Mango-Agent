# FirmAgent：真实 qemu 多代 coverage-guided corpus

日期：2026-12-30。目标：补齐 FirmAgent corpus fuzzer 的“真实 qemu 非 crash
base 完成 multi-generation corpus fuzzing”缺口。历史记录中 DIR-615 fixture 的
base coverage 已 crash，corpus 阶段从未真实执行；本轮在 AC15 `formSetCfm` 上
跑通。

## 口径

- 真实固件：Tenda AC15，armel `httpd`；
- rootfs：`ac15-rootfs-clean-round39` 副本，带
  `libnvram_shim.so`、`nvram`；
- 为 AC15 的 coverage qemu 启动 `cfmd`（`QEMU_SET_ENV=LD_PRELOAD=...`），
  `/var/cfm_socket` 就绪后开始请求；cfmd 日志确认 `[nvshim] loaded`；
- 真实动态链：既有 `C0179-a0/formSetCfm` chain 3，source
  `funcpara1`，2048B row；该 chain 在真实动态中是 `dynamic_no_crash`；
- 使用真实 accepted-adapter auth pre-requests；`pre_requests_used=true`；
- 仍为 **runtime-assisted**（shim/NVRAM/cfmd），不是 strict profile-less；
  本结果不改变 dynamic verdict、不是漏洞结论、不计算 precision。

## 运行

`dynamic_coverage_feedback` 的 `run_for_folder` 没有暴露 `firmagent_*` 参数，
本轮直接调用真实 `request_fuzzer.fuzz_request`，输入来自真实动态链 row：

```text
seed length = 2048
max_candidates = 64
max_generations = 3
max_corpus = 8
max_length = 4096
dfilter = 0x8000..0xefce0
```

运行脚本：`docs/evidence/2026-12-30-firmagent-real-corpus/run_ac15_coverage.sh`。

## 结果

```text
base coverage = 1918 PCs, status=ok
generation 1 = 32 attempts
  type:array: pcs=1929, new_pcs=14, status=ok
  corpus 增至 2 (base + type:array 后代)
generation 2 = 4 attempts
  duplicate / prefix_a / suffix_a / truncate_half
  均 pcs=1929, new_pcs=0, status=ok
total attempts = 36
all attempt statuses = 36/36 ok
positive = false, positive_attempts = []
coverage_total = 1932
elapsed_s = 86.9
```

这证明在真实 qemu + 认证 pre-requests 下至少执行了 generation 1 和
generation 2；corpus 不是只有初始 seed，而是被新 coverage 驱动的后代。
本轮的 mutation 没有产生 crash，因此没有新的动态 positive 或安全结论。

## 失败/负向路径（保留）

- DIR-615 `sub_411B48` / `sub_411EC4` 与 AC15 `formSetCfm` 相比，coverage qemu
  在带认证 pre-requests 时当前 base 会 crash；不带 pre-requests 时 base
  no-crash，但请求没有到达目标 handler，10 个 target/seed 组合都停在
  generation 1、`new_coverage=0`、corpus=1。证据在
  `attempt-nopre-multigen-scan/`；这解释了“无认证 base”不能代替真实多代证据。
- 这轮没有修改产品动态判定；上述失败不影响既有的 6 case/AC15/ASUS 动态结果。

## 证据

- `docs/evidence/2026-12-30-firmagent-real-corpus/ac15-formsetcfm-multigen/`
  - `summary.json`、`fuzz-result.json`（36 次尝试与 corpus 完整明细）
  - `run.log`、`cfmd.log`、`dynamic.json`、`report.json`
  - 运行脚本：`run_ac15_coverage.sh`、
    `run_generic_direct_corpus.py`、`run_generic_direct_corpus.sh`
- `docs/evidence/2026-12-30-firmagent-real-corpus/attempt-sub_411B48-base-crash/`
- `docs/evidence/2026-12-30-firmagent-real-corpus/attempt-sub_411EC4-seed1024-base-crash/`
- `docs/evidence/2026-12-30-firmagent-real-corpus/attempt-sub_411EC4-seed1024-nopre-gen1/`
- `docs/evidence/2026-12-30-firmagent-real-corpus/attempt-nopre-multigen-scan/`
- `docs/evidence/2026-12-30-firmagent-real-corpus/diagnose-sub_411EC4-pre-vs-nopre/diagnostic.log`

## 仍待推进

- 还没有真实 corpus generation 产生 crash/positive；本轮仅证明多代执行与
  coverage 反馈真实发生；
- mutation 只覆盖 URL-encoded 单一源字段，协议覆盖仍有限；
- QEMU 覆盖信号是 basic-block PC 集合，不是完整 edge/branch coverage；
- FirmAgent 的 LLM taint/PoC 闭环仍需可用模型与真实正例验证。

## 后续搜索（Round 33）

在 64/200/512/1024/2048B 五个真实 row 上重复 multi-generation corpus：均
`positive=false`，generations 到 2，corpus 2–3，无 corpus crash。随后用最终
代码的 `dynamic_coverage_feedback` 复验 field-guard 阶段，chain 3/4 均命中
真实 qemu crash positive（1949 PCs，+41，10.0s）。因此当前证据是：

- multi-generation corpus 可执行，但源字段-only mutation 尚未产生 positive；
- coverage feedback 的 field-guard 阶段确有真实 positive，且最终代码可复现。

详见 `docs/2026-12-30-AC15-Corpus-Seed-Search-and-Coverage-Positive.md`。
