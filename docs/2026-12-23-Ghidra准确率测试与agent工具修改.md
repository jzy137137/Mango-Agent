# Ghidra 准确率测试与 agent 工具修改（2026-12-23 晚）

目标：Ghidra 后端可用后，跑真实准确率测试，并按测试暴露的问题修改 agent 工具。

---

## 1. 当前可用资源（18:30 检查）

```text
DeepSeek API：仍 HTTP 402 账户余额不足 → 不能跑真实 DeepSeek 准确率
IDA MCP：已恢复 200，但当前打开的是另一个固件
         （D:\chatgpt\mango-agent\runs\fwmap-baseline\...\usr\sbin\httpd，base=0x400000，sha=8dc8...）
         → 不是 rebuild4 truth 对应的 binary；因此仍用 Ghidra 后端，不依赖 IDA
Ghidra 后端：已就绪（dump: bench/ghidra-dump-rebuild4-20261223；config.ghidra.json）
本地模型：Qwen2.5-7B GGUF（llama.cpp CPU，18080），零 API 费用但慢
```

因此本轮“真实模型准确率测试”只能用本地 Qwen2.5-7B；DeepSeek 真实准确率仍需余额/实验室模型。

---

## 2. Ghidra 规则基线（前一轮）回顾

```text
seeded rule-mock（确定性链规则）：TP 34/35，FP 0/5，precision 1.0，completed 40/40
Ghidra 盲测 rule-mock：125 handler，truth 34/35（97.14%），CVE 42/43（97.67%），
  non-truth supported 18，precision_relative_nvd 65.38%，negatives 0/4
```

→ 这是“有链就 supported”的规则基线，不是 LLM 准确率；真实模型尚未跑。

---

## 3. 本地 Qwen2.5-7B + Ghidra 真实模型 pilot（第一次）

配置：`config.ghidra.local7b.json`
（Ghidra 后端；llama-server `http://127.0.0.1:18080/v1`；local_model/local_prompt=true；
objective=fast；max_evidence_chars=8000；timeout=900s）

测试例：`addWifiMacFilter` 0x955ec（truth overflow；Ghidra 链 3 条，entry_role handler）

结果（`bench/ghidra-local7b-pilot-20261223.json`）：

```text
status completed；review insuffient_evidence（FN）；4 rounds；9 tool calls；4 model requests
seconds_wall 601.5s；tokens 36,132（prompt 35,506 + completion 626）
```

模型实际工具调用：

```text
round1：functions, string_page, (decompile initial)
        callers(0x955ec), xrefs(0x955ec), classify_source(FUN_0002ba8c→request_getter),
        extract_chains(0x955ec→3 chains)
round2：callers(dup), decompile(dup), def_use(0x955ec→[]), entry_role(FUN_0002ba8c→handler_callee)
round3：finish insufficient（被 stability guard 拒？实际 entry_role 已成功，guard 通过）
round4：finish insufficient
```

模型最终理由：“现有证据不足以证明存在缓冲区溢出；需要验证 FUN_000952a0 的长度限制”。

### 暴露的问题（按测试结果）

```text
1. 模型把 entry_role 调用在 source getter FUN_0002ba8c 上（返回 handler_callee），
   而不是候选 handler addWifiMacFilter 上（应为 handler）。
2. 旧 stability guard 只检查“成功调用过 entry_role”，不检查 entry_role 的目标是不是
   候选函数；因此 entry_role(source getter) 也满足了 guard。
3. 模型即使看到 extract_chains(3 条 external_input_candidate 链)，仍以“未证明 helper
   长度限制”为由判 insufficient；与 strict guard 的“runtime bounds 放 missing_evidence”
   规则不一致（小模型能力问题，但提示可强化）。
4. 小模型重复调用 callers/decompile（被 gate 拒绝 duplicate_request），浪费一轮。
```

---

## 4. 根据测试结果修改的 agent 工具

修改文件：`agent.py`（+ `docs`/tests）

### 4.1 候选 handler 的 entry_role 成为 stability guard 硬要求

新增 `_seeded_candidate_name(state)`：从 `state.candidate` 或 `task.goal`（“只分析 seed 指定的函数
<name> <addr>”）取候选函数名。

1) `request_packet` 指令新增：

```text
Candidate handler for this task: <name>. Call entry_role(<name>) on the candidate function
itself before finishing; entry_role on a source getter/helper does NOT establish that the
candidate is a handler.
```

2) `validate_finish` stability guard 新增校验：

```text
必须有成功的 entry_role evidence，且其 result.name 或 args.name == 候选 handler 名；
否则拒绝 finish：
  "Stability guard: entry_role on the candidate handler <name> itself is required;
   entry_role on a source getter/helper is not enough"
```

3) 对 local model 额外提示（仅 `local_prompt`）：

```text
若 extract_chains(candidate) 有 request_getter/request_api/external_input_candidate 链，
且 entry_role(candidate) 是 handler → 报告 supported；未证明的 runtime bounds 放
missing_evidence。
```

→ 对 DeepSeek seeded R0/R1 无影响（它们本来对 candidate handler 调 entry_role，且已有的
558 tests 全过）；对本地小模型/盲流程中“只对 source helper 调 entry_role”的退化有拦截。

### 4.2 其余（Ghidra 适配器阶段已完成，沿用）

```text
- handler map：ExtractHandlers + data-ref table + route dispatcher → known_handlers；
  entry_chain.role 优先使用；truth35 35/35 handler，negatives 4/5 handler。
- collect_blind_candidates 改用 create_ida，支持 Ghidra / evidence_pack。
- GhidraDumpBackend 的 decompile/decompiler_info/xrefs/read_memory 等覆盖全部本地工具。
```

---

## 5. 修改后的验证

```text
全量测试：558 tests OK（新增 guard 后）
mock/rule-mock 回归（待跑，见下）
本地 7B pilot v2（加 guard/prompt 后重跑 addWifiMacFilter）：见 §6
```

---

## 6. 本地 7B pilot v2（加 guard/prompt 后）与 v3（再补提示）

### v2：guard/prompt 生效，但仍 insufficient

`bench/ghidra-local7b-pilot-v2-20261223.json`（18:46–18:58）：

```text
status completed；review insufficient_evidence（FN）；4 rounds；9 tool calls；4 model requests
seconds_wall 711.9s；tokens 51,039（prompt 49,721 + completion 1,318）
evidence 序列：
  functions, string_page, decompile,
  callers, callees, classify_source(FUN_0002ba8c→request_getter),
  entry_role(addWifiMacFilter→handler ✓), extract_chains(3条), backward_slices(25 slices, unresolved)
review 理由：backward_slices 显示格式化 sink，但输入来源未解析；要求动态分析/长度限制 → insufficient
```

**改进生效**：模型现在对 **candidate handler** 调 `entry_role`（不再是 source getter），guard 通过；
但模型又拿 `backward_slices` 的 unresolved/source_not_found 当反证，忽略 `extract_chains` 的
3 条 external_input_candidate 链。这是小模型的证据权重问题，提示可继续引导。

### v3：补充“backward_slices unresolved 不是反证”提示

`agent.py` local prompt 增加：

```text
Do not treat backward_slices unresolved/source_not_found or an empty def_use result as
counter-evidence: extract_chains(candidate) is authoritative for the source->sink chain.
```

`bench/ghidra-local7b-pilot-v3-20261223.json`（18:59–19:08）：

```text
status completed；review insufficient_evidence（FN）；3 rounds；10 tool calls；3 model requests
seconds_wall 476.8s；tokens 27,728（prompt 27,124 + completion 604）
evidence：functions,string_page,decompile,entry_role(addWifiMacFilter→handler ✓),
          extract_chains(3条), classify_source, xrefs, callers, callees, backward_slices
summary：“当前证据不足以支持或反驳缓冲区溢出的存在”；模型仍称“未发现直接的输入源/输出目标”
```

→ 提示/guard 已让 entry_role 正确落在 candidate handler 上；但 7B 仍没把 `extract_chains` 的
request-derived 链当作证据，属于小模型推理能力限制（同样的证据 DeepSeek R0 曾支持 31/35）。
不会再花时间调 7B prompt。

### 本地 7B pilot 小结

```text
v1：entry_role 调错到 source getter（工具/提示缺口）→ 已修 guard + prompt
v2：entry_role 修正为 candidate handler；仍被 backward_slices 误导 → 已加 local prompt 澄清
v3：entry_role 仍正确；模型仍不采纳 extract_chains 链 → 不再继续调 7B
成本：v1 601.5s/36,132 tokens；v2 711.9s/51,039 tokens；v3 476.8s/27,728 tokens（本地 CPU，无 API 费用）
→ 7B 不适合本任务；真实准确率需要 DeepSeek 余额或更强模型/实验室 GPU。
```

## 7. 结论与下一步

```text
真实 DeepSeek 准确率：仍 HTTP 402，未测到；不能用 rule-mock 数字代替。
本地 Qwen2.5-7B 真实模型 pilot（Ghidra 后端）：1 例 addWifiMacFilter，v1/v2/v3 均 insufficient（FN），
  601.5s / 711.9s / 476.8s；它暴露并验证了两项工具/提示缺口：
    (1) entry_role 调在 source helper 上 → candidate entry_role 成为 stability guard 硬要求；
    (2) local prompt 澄清 backward_slices 不覆盖 extract_chains；
  但 7B 仍无法正确使用链证据 → 不是可替代 DeepSeek 的模型。
Ghidra 规则基线（不是 LLM）：seeded 34/35、FP0/5；盲测 34/35、non-truth 18（precision 65.38%）。
agent 工具修改：candidate handler entry_role guard + candidate 指令 + local prompt 提醒；558 tests OK。
下一步（需要资源）：
  - 有 DeepSeek 额度/实验室模型后，用 config.ghidra.json 跑 seeded35 与 blind125 的真实准确率；
  - 目前不要用 7B 的结果；Ghidra 后端已 ready，ID A 不再是必要条件。
```
