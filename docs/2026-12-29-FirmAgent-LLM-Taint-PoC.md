# FirmAgent 第二段：LLM taint/PoC 接入新固件流水线（第十轮）

日期：2026-12-29。第九轮补了 coverage-guided request corpus fuzzer；这一轮
把已有的 LLM PoC 候选与 taint 分析接入新固件动态结果后的可选阶段，并把
corpus 证据送入模型。模型仍然只提议，候选不是漏洞结论。

## 已有基础（本轮之前）

- `mango/dynamic/dynamic_poc_assist.py`：
  - 只对 `dynamic_no_crash` / `dynamic_unverified` 链工作；
  - 模型返回有界候选，参数名必须在现有 source/请求字段白名单内；
  - 候选写入 `poc-assist.json` / `poc-assist.md`；
  - `verify_for_folder` 才实际执行候选，结果单独记录，不改
    `dynamic.json` 的链级 verdict。
- `mango/dynamic/taint_assist.py`：
  - 同一证据包上让模型给出 `tainted` / `blocked` / `unknown`；
  - 返回值带候选和拒绝项；
  - `suggest_for_folder(..., include_taint=True)` 已经会调用它。
- CLI `agent.py poc-assist` 已存在，但之前没有暴露 `--include-taint`。

## 这轮实现了什么

### 1. corpus 证据进入模型数据包

`dynamic_poc_assist._coverage_context` 现在从 `coverage-feedback.json` 的
`chains[*].firmagent` 提取紧凑摘要：

- `attempt_count`、`corpus_size`、`new_coverage`、`coverage_total`；
- `max_generations`、`max_corpus`；
- 出现过的 mutation operator；
- 只暴露真正带来新 PC 或 crash 的 bounded attempt 记录：
  `generation` / `operator` / `new_pcs` / `pcs` / `status`。

不把原始固件响应、完整候选值或文件系统路径塞进提示词。PoC/taint 的 system
prompt 明确说明：**corpus coverage 是 reachability proxy，不是 taint 证明**。

### 2. CLI 暴露 LLM taint

```bash
python -X utf8 agent.py poc-assist RUN_DIR --include-taint
```

`--include-taint` 让现有 `suggest_for_folder` 在候选生成之后，再对同一链询问
一次 taint 分析。仍然可以用 `--no-model --verify` 单独执行已有的候选验证。

### 3. 新固件流水线增加 post-dynamic LLM 阶段

本地和 SSH 入口都增加了可选阶段，写入 `--outdir/firmagent-assist.json`：

- 默认在引擎函数里关闭（`firmagent_assist=False`），避免无意改变旧调用；
- `mango.dynamic.new_firmware_pipeline` CLI 默认启用，可用
  `--no-firmagent-assist` 关闭；
- 默认最多处理 2 个非 positive folder、每个 folder 最多 2 个候选；
  `--firmagent-assist-max-folders`、`--firmagent-assist-max-candidates` 可调；
- 默认包含 LLM taint；`--no-firmagent-taint` 只请求 PoC 候选；
- 复用流水线的 `chat`（共享调用/ token ledger），不单独创建模型客户端。

两种运行方式：

1. **本地模式**
   - 动态阶段结束后，对 `records` 中非 positive 的 folder 调用现有
     `suggest_for_folder`；
   - 每个 folder 的 `poc-assist.json` / `poc-assist.md` 留在原 report folder；
   - `firmagent-assist.json` 记录聚合计数、taint 摘要和限制。
2. **SSH 模式**
   - 只把目标 folder 的 `dynamic.json`、`report.json` 以及可选的
     `coverage-feedback.json` / `reachability.json` 复制到 host 的
     `outdir/firmagent-assist/<folder>/`；
   - 用 VM 证据在 host 上调模型；
   - 不向远端写文件，不重启远端服务，也不重新执行候选；
   - 结果明确写 `mode: ssh-host-copy`、`verified: false`。

### 4. 明确边界

- 这个阶段 **不修改** `dynamic.json`、`coverage-feedback.json` 或
  `run_conditions`；
- 不调用 `verify_for_folder`，因此 `firmagent-assist.json` 的
  `verified` 恒为 `false`；
- 模型建议只是候选，仍必须用确定性执行观察到 crash 或 exec effect 才能成为
  验证证据；
- 候选验证仍是显式步骤；没有把 LLM 候选自动当作 crash/positive。

## 验证

- Windows 全量（设置 `MANGO_AC20_BINARY`）：
  `Ran 847 tests / OK (skipped=6)`。
- VM POSIX 定向（init/runtime/repair/pipeline/fuzzer/poc/taint）：
  `Ran 155 tests / OK`。
- 新增测试：
  - corpus 摘要进入模型 packet；
  - 本地 LLM 阶段使用 fake chat 生成候选 + taint，并确认
    `dynamic.json` 字节不变；
  - SSH 阶段只读复制证据到 host，确认 candidate/taint 两次调用；
  - 本地 pipeline 串起 post-dynamic 阶段并写出 `firmagent-assist.json`。
- CLI help 已确认暴露 `poc-assist --include-taint` 以及 pipeline 的
  `--no-firmagent-assist` / `--firmagent-assist-max-*` /
  `--no-firmagent-taint`。

## 本轮没有做到

1. **没有真实模型 smoke test**：该 shell 中配置引用的
   `MANGO_AGENT_API_KEY` 未设置，因此本轮验证使用的是确定性 fake chat；
   `model-smoke-not-run.txt` 已记录。
2. **没有自动验证 LLM 候选**：本地和 SSH 阶段都只生成候选；真实执行仍要
   显式 `verify_for_folder`，SSH 阶段结束后服务已清理，需要重新启动服务才能
   验证。
3. **没有新的固件 dynamic / strict benchmark 结果**；6 case 未重跑。
4. coverage-guided corpus 的真实 qemu 多代正例仍未取得。
5. 第 10 轮结束时 service identity 仍不是逐请求 gate；第 11 轮已加入，
   见 `docs/2026-12-29-Service-Identity-Request-Gate.md`。init/wait 配置仍未
   完整进入 `run_conditions`。第 13 轮已加入 TinyEMU RV64 参考板 runner，
   但尚未接入产品入口或目标固件 tier B。

## 下一条可验证的路径

1. 设置模型凭据后，对一条真实 `dynamic_no_crash` chain 运行
   `poc-assist --include-taint`，保存真实模型输出与验证结果；
2. 在服务仍存活时把 LLM 候选验证接入 coverage pass，或明确设计成两阶段
   （先提案、再重启服务验证）；
3. 第 13 轮已加入 TinyEMU RV64 固定参考板；下一步把它接入产品入口并扩展到
   目标固件 tier B，再安排未见固件的只读验收。

证据：

- `docs/evidence/2026-12-29-firmagent-llm-assist/windows-full-test.log`
- `docs/evidence/2026-12-29-firmagent-llm-assist/vm-targeted-tests.log`
- `docs/evidence/2026-12-29-firmagent-llm-assist/poc-assist-help.txt`
- `docs/evidence/2026-12-29-firmagent-llm-assist/pipeline-help.txt`
- `docs/evidence/2026-12-29-firmagent-llm-assist/model-smoke-not-run.txt`
