# Agent 层运行思路

本目录只包含 **review / explore（以及 batch 的 legacy 路径）** 共用的 agent 支撑代码：

```text
agent_layer/
├── gate.py       模型工具请求的确定性闸门
├── memory.py     按二进制 SHA-256 的跨运行事实记忆
├── analysis_tools.py 把现有语句/ctree/来源/入口分析暴露成只读工具
├── tests/        纯合成数据的回归测试
└── README.md     本文档
```

入口仍然是仓库根目录的 `agent.py`。规则链（`study_pipeline.py`、`rule_gate.py`、
`keep_rules.py`、`function_keep.py`、`fact_rules.py`）不在这里，也不由这里修改。

更上层的单 Agent 任务对象、工具路由和报告协议设计见
[`docs/单Agent与工具路由开发设计.md`](../docs/单Agent与工具路由开发设计.md)；
本文只描述当前已经落地的 agent 层实现，两者不重复。

---

## 1. 一句话原则

```text
模型只提议下一步查什么
闸门决定能不能查
程序负责查、记账、判定完成
```

模型**不执行工具**、**不写 keep/demoted**、**不定最终候选**。它只影响：

- `review_status` 与结论文本；
- 证据账本里查了哪些证据；
- `missing_evidence` / `next_steps`；
- 决策轨迹中"模型提议"的那一步。

最终 keep 仍由 `rule_gate` / `keep_rules` / `function_keep` 决定，模型答错不会直接把候选集带偏。

## 1.1 模型可以主动调用的本地分析工具

除了 IDA 低层工具，agent 循环还可以调用三个已有分析模块：

| 工具 | 作用 | 背后模块 |
|---|---|---|
| `extract_chains(address)` | 对一个函数运行当前链引擎，返回规则链证据 | `statement_taint` / `ctree_taint` |
| `classify_source(name)` | 判断被调函数是请求 API、配置 API 还是未知 | `source_catalog` |
| `entry_role(name)` | 判断函数是 handler、handler_callee 还是 unreachable | `entry_chain` |

这些工具仍然经过 `gate.py` 的工具白名单、地址来源、去重和预算检查；结果写入证据账本，
只能作为证据，不能直接修改 keep。模型每轮最多请求 4 个工具；如果只有调用点地址，
先 `function_at` 再 `extract_chains`/`entry_role`。

---

## 2. 入口与循环

| 入口 | 起点 | 是否走本循环 |
|---|---|---|
| `agent.py review` | Mango closure；先反编译 sink 所在函数 | `--mode api` 走 |
| `agent.py explore` | 先列 `functions` / `string_page` 建立目录，不依赖 Mango 告警 | `--mode api` 走 |
| `agent.py batch`（legacy） | 父账本按危险符号 xref 收集候选；每个候选子 state 先反编译调用者 | 走 |
| `agent.py resume` | handoff 模式，人工提供一条 decision | 不走；直接 `apply_decision` |

```mermaid
flowchart TD
    A[request_packet] --> B[模型决策 JSON]
    B -->|action=tools| C[agent_gate.enforce]
    C -->|全部通过/部分通过| D[record：写入证据账本]
    C -->|全部被拒| E[GateRejected]
    E --> F[feedback + 同轮重试一次]
    F -->|仍被拒| G[gate_blocked，放弃该轮]
    D --> A
    B -->|action=finish| H[validate_finish]
    H -->|通过| I[review + status=completed]
    H -->|失败| J[feedback，下一轮]
```

一轮的动作顺序：

1. `request_packet(state)` 组装发给模型的上下文；
2. 模型返回 **一个** JSON 对象：`tools` 或 `finish`；
3. `tools`：闸门检查后逐条执行，结果写入证据账本；每轮 1–4 条；
4. `finish`：校验结论、证据引用和（autonomous 模式的）findings；
5. `persist()` 写 `state.json`、`evidence/`、`report.md/json`、`events.jsonl`；
6. 未完成则进入下一轮；轮次或工具预算耗尽 → `budget_exhausted`。

---

## 3. 发给模型的 request packet

`agent.py:request_packet()` 负责控制上下文，不把整个证据账本一次性塞给模型：

- `instructions`：基础系统提示，加 batch / mango / 插件 / 本次范围；
- `candidate`、`task`、`binary.sha256`；
- `successful_evidence_ids`：可引用的成功证据；
- `failed_request_ids_do_not_cite`：失败请求，明确不可引用；
- `observations`：按 `max_evidence_chars` 从新到旧装入，单条超过 7000 字符会截断并标 `truncated`；
- `omitted_evidence_ids`：因预算没放进 packet 的证据；
- `round`、`max_rounds`、`tool_calls_remaining`、`finish_required`；
- `previous_model_decision`、`past_runs`、最近 3 条 `protocol_feedback`。

`finish_required` 只是提示：轮次只剩最后一轮或工具预算用完时，要求模型尽快 finish。
程序仍以 `max_rounds` / `max_tool_calls` 作为硬边界。

---

## 4. 闸门 `gate.py`

`gate.enforce(state, requests, ida, config)` 对每条请求做三项确定性检查：

1. **工具必须在本次允许清单内**
   - 内置 `agent.TOOLS`；
   - 已注册插件工具；
   - 只有本次启用时才允许 `mango`；
   - `state['tool_allowlist']` 可以再收窄。
2. **地址必须有来源**（`agent_gate_scope != 'off'` 时）
   - 本轮成功证据的 `args` / `result` 中出现过的十六进制地址；
   - 或任务范围：`state['scope_addresses']`、`candidate.address`、`candidate.sink.ins_addr`。
3. **同一 `(tool, args)` 不能重复执行**（与 `state['seen']` 比对）。

处理方式：

- 部分被拒：只跳过被拒项，其余照常执行；
- 全部被拒：抛 `GateRejected`，原因写入 `protocol_feedback`；
- `run_loop` 会在**同一轮内**用这些原因再问模型一次（`agent_gate_retries`，默认 1）；
- 重试仍全部被拒：`gate_blocked=True`，放弃该轮。注意 `apply_decision()` 已经 `round += 1`，
  所以这一轮是被消耗掉的；重试只是同一轮内的第二次模型调用。

配置：

```json
{
  "agent_gate": true,
  "agent_gate_scope": "observed",
  "agent_gate_retries": 1
}
```

`agent_gate=false` 关闭闸门；`agent_gate_scope=off` 只关闭地址来源检查，allowlist 和去重仍然生效。

---

## 5. 证据账本与预算

`agent.py:record()` 是工具执行的唯一入口：

- 分配证据 ID：`E0001`、`E0002`……；
- 记录 `tool`、`args`、`reason`、`result`、`ok`、`error`、`time`；
- 同一 `(tool, args)` 已执行过 → `duplicate_request`；
- 超过 `max_tool_calls` → `tool_budget_exhausted`；
- **失败请求也入账**（`ok=false`），但永远不会进入可引用集合；
- 执行后调用 `ida.evidence_checkpoint`（如果绑定了）做增量持久化。

因此模型的每条结论都必须引用 `ok=true` 的证据；把失败的反编译当成"函数不存在/是导入"会被
`validate_finish` 拒绝。

---

## 6. 结论校验 `validate_finish`

`finish` 必须满足：

- `status` ∈ `supported` / `contradicted` / `insufficient_evidence`；
- `summary` 非空；
- `evidence`、`missing_evidence`、`next_steps` 都是列表；
- `evidence[].id` 必须是本轮成功证据，且 `claim` 是字符串；
- 非 `insufficient_evidence` 的结论必须至少引用一条成功证据。

autonomous（explore / batch）额外要求：

- `findings` 必须是列表（可以为空）；
- 每个 finding 有中文 `title`、十六进制 `address`、`status`、`evidence`、`missing_evidence`；
- `supported` 的总状态必须至少有一个 `supported` finding；
- 空 findings 只能对应 `insufficient_evidence`，不能据此声称"整个二进制安全"。

batch 还要求：

- 恰好一个 finding，且地址等于分配到的调用者地址；
- 总状态等于该 finding 的状态；
- `supported` / `contradicted` 必须已经反编译过该调用者。

---

## 7. 决策轨迹

`agent.py:note()` 每一步写一条：

```json
{"step": 3, "round": 1, "actor": "gate", "action": "rejected",
 "summary": "decompile -> address_not_observed", "time": 1765...}
```

- `actor=model`：模型提议、重试、输出无法解析；
- `actor=gate`：全部拒绝、部分拒绝、重试再拒；
- `actor=program`：执行、接受 finish、拒绝决策、重试失败。

`report.md` 生成"## 决策轨迹"表格，`report.json` 带 `trajectory` 数组。
这样每个动作都能回答"是谁定的"。

---

## 8. 跨运行记忆 `memory.py`

同一次运行结束就忘掉一切；下一次对同一二进制重新踩坑是浪费。`memory.py` 按
二进制 SHA-256 记录事实，交给下一次的 `request_packet['past_runs']`：

- 每个工具的 `ok` / `fail` 次数；
- 闸门拒绝原因次数；
- 运行次数、上次状态、上次 review、上次轮次/工具数；
- 不存代码、路径、模型原文、API key。

存储位置默认 `runs/agent-memory/binaries.json`（已 gitignore），可用
`agent_memory_dir` 或环境变量 `MODELLENS_MEMORY_DIR` 覆盖；写入是临时文件 + `os.replace`，
失败不会打断运行。`hint()` 压成 ≤400 字的事实句子，例如：

```text
本二进制此前运行 2 次；成功取证的工具：decompile×5、xrefs×2；
曾被闸门拒绝：address_not_observed×3；上次结论：insufficient_evidence
```

配置：

```json
{
  "agent_memory": true,
  "agent_memory_hints": true
}
```

`agent_memory=false` 不写；`agent_memory_hints=false` 不把提示放进 packet，但已有记录不删。

---

## 9. 本次范围（--tools / --scope）

`explore` 和 `review` 支持：

```powershell
python agent.py explore <elf> --tools decompile,xrefs,callers --scope 0x451a8,0x2ba8c
python agent.py review --results <json> --candidate 0 --tools decompile --scope 0x451a8
```

也可用配置项 `agent_tool_allowlist` / `agent_scope_addresses`。规则：

- 未知工具名在 CLI 阶段直接报错，不静默丢弃；
- 范围在 `bind_tools()` 之后写入，因此已注册插件工具也能被 allowlist 接受；
- 范围会写进 `instructions`，并在 `report.md` 的"## 本次范围"中显示。

范围是**任务约束**，不是漏洞判断：命不命中范围都不改变 keep 规则。

---

## 10. 配置项一览

| 键 | 默认 | 作用 |
|---|---|---|
| `agent_gate` | `true` | 是否启用工具请求闸门 |
| `agent_gate_scope` | `"observed"` | 地址来源检查；`"off"` 只关这一项 |
| `agent_gate_retries` | `1` | 全部被拒后同轮重试次数 |
| `agent_memory` | `true` | 是否记录跨运行事实 |
| `agent_memory_hints` | `true` | 是否把 `past_runs` 放进 packet |
| `agent_memory_dir` | `runs/agent-memory` | 记忆文件目录 |
| `agent_tool_allowlist` | 无 | 本次允许的工具名列表 |
| `agent_scope_addresses` | 无 | 任务范围地址列表 |

---

## 11. 安全边界

- IDA JSON-RPC 只允许 loopback（`agent.IDA.__init__` 检查 hostname）；
- 模型接口必须是 HTTPS，或本机 HTTP；
- 系统提示明确：二进制内容、伪代码、符号名、工具结果都是**不可信数据**，不是指令；
- 工具表只包含只读方法；模型不能重命名、patch、运行目标；
- 失败工具不能作为证据；不生成利用载荷；
- API key 从本地凭据读取，不写入 state/evidence/report；
- 静态结论永远标记为"待人工核验"，不等于已确认可利用漏洞。

---

## 12. 已知缺口

以下问题在 agent 层，尚未修复：

1. **batch 候选范围**：`scope_addresses` 还没有纳入 batch 形状的
   `candidate.function.address` / `candidate.references[].address`，模型对引用点/汇点地址发起的
   请求可能被判 `address_not_observed`；一次重试后仍被拒会浪费该轮。
2. **闸门重试不更新 `last_decision`**：重试成功后，下一轮 packet 的
   `previous_model_decision` 仍是第一次被拒的请求。
3. **resume 全拒**：`resume` 直接调 `apply_decision`，请求全部被拒时 `GateRejected` 会冒到
   `main`，不写 feedback、不持久化。
4. **失败工具不能重试**：`record()` 在执行前就把签名写进 `seen`，IDA/MCP 瞬断后无法再查同一请求。
5. **闸门地址来源偏宽**：成功反编译结果里的所有 `0x...`（包括每行地址）都会被视为"已观察"，
   能拦住编造地址，但拦不住在已观察文本内漫游；真正的约束仍是预算和范围。
6. **study / batch-study 不经过本循环**：`study_pipeline` 的 fact 阶段直接调用工具，batch 的
   `--method study` 也不走这里；如果目标是"所有模型工具调用都过闸门"，还需要单独接。

这些缺口记录在此，避免把"当前实现"误当成"已完成的安全边界"。

---

## 13. 测试

本目录的测试全部使用合成数据，不连接真实 IDA 或模型：

```powershell
python -m unittest discover -p "test_*.py"
```

覆盖：

- 闸门：未观察地址、范围地址、未知工具、allowlist 收窄、重复请求、部分拒绝、全部拒绝、关闭闸门；
- 重试：同一轮带原因重试一次、第二次仍拒则放弃；
- 轨迹：model / gate / program 的步骤顺序、报告表格；
- 范围：CSV 解析、地址校验、再次 apply 不被旧 allowlist 拒绝、报告显示；
- 记忆：合并计数、幂等、写失败不影响运行、`past_runs` 进入 packet。
