# Agent 层运行思路

本目录只包含 **review / explore（以及 batch 的 legacy 路径）** 共用的 agent 支撑代码：

```text
agent_layer/
├── gate.py       模型工具请求的确定性闸门
├── memory.py     按二进制 SHA-256 的跨运行事实记忆
├── analysis_tools.py 把现有语句/ctree/来源/入口分析暴露成只读工具
├── task.py       版本化的 agent-task/1 任务对象
├── route.py      规则优先的 agent-route/1 路由器
├── evaluation.py 固定场景的路由协议评估
├── candidate_coverage.py 候选队列对 AC15 真值的覆盖检查
├── objective_eval.py fast/balanced/accurate 的 seeded 对照运行器
├── rule_eval.py   纯规则 Study 的同批基线运行器
├── pure_model_eval.py 无工具一次性模型的基线运行器
├── cve35_eval.py  AC15 35 个 CVE 真值的全量 seeded 评估
├── escalation_eval.py 首次未支持时升级复跑并合并结果
├── triage_batch.py 对 triage 选中的候选逐个运行 Agent
├── triage_eval.py 合并候选选择覆盖与复核指标
├── firmware.py 固件 profile 检测、FirmwareAdapter 与 generic fallback
├── cost_model.py  有限策略集的耗时/覆盖估算与降档
├── path_search.py 有限动作集上的穷举路径规划
├── metrics.py     运行耗时/首次证据/轮次/人工介入指标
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
| `extract_chains(address)` | 运行当前链引擎，返回链证据；0 链时附带 `source_classes` | `statement_taint` / `ctree_taint` |
| `classify_source(name)` | 判断被调函数是请求 API、配置 API 还是未知 | `source_catalog` |
| `entry_role(name)` | 判断函数是 handler、handler_callee 还是 unreachable | `entry_chain` |
| `candidate_queue(focus, offset, count)` | 分页枚举 cmdi/overflow 危险符号的调用者，作为候选起点 | `batch_analysis` 的 sink 集合 |
| `map_endpoints(address)` | 提取 `websFormDefine` / `websUrlHandlerDefine` 等端点映射 | `endpoint_analysis` |
| `auth_profile(address)` | 查找 handler 内是否有鉴权动作 | `auth_catalog` |
| `flow_chains(address)` | 对函数运行有界 may-flow 分析 | `flow_analysis` |
| `backward_slices(address)` | 从危险 sink 反向切出源变量 | `backward_slice` |

这些工具仍然经过 `gate.py` 的工具白名单、地址来源、去重和预算检查；结果写入证据账本，
只能作为证据，不能直接修改 keep。模型每轮最多请求 4 个工具；如果只有调用点地址，
先 `function_at` 再 `extract_chains`/`entry_role`。

`extract_chains` 的 `source_classes` 会把函数里识别到的 `GetValue` / `websGetVar`
等 helper 标成 `config_api` / `request_api` / `request_getter`，帮助模型区分配置值和
请求值；它仍然是证据，不是最终结论。

---

## 2. 入口与循环

| 入口 | 起点 | 是否走本循环 |
|---|---|---|
| `agent.py review` | Mango closure；先反编译 sink 所在函数 | `--mode api` 走 |
| `agent.py explore` | 先列 `functions` / `string_page` 建立目录，不依赖 Mango 告警 | `--mode api` 走 |
| `agent.py batch`（legacy） | 父账本按危险符号 xref 收集候选；每个候选子 state 先反编译调用者 | 走 |
| `agent.py resume` | handoff 模式，人工提供一条 decision | 不走循环；经 `apply_handoff` 校验并持久化 |

### 2.1 任务对象 `agent-task/1`

每次运行在 `state['task']` 保存版本化任务，而不是只从 CLI 参数临时拼：

```json
{
  "schema": "agent-task/1",
  "goal": "检查外部输入是否能到达命令执行",
  "focus": "cmdi",
  "workflow": "autonomous_static_analysis",
  "binary": "firmware.elf",
  "address": null,
  "scope_addresses": ["0x451a8"],
  "constraints": ["只读分析", "所有结论引用证据"],
  "limits": {"max_rounds": 6, "max_tool_calls": 16}
}
```

三个入口对应的 `workflow`：

| 入口 | workflow |
|---|---|
| `review` | `candidate_review` |
| `explore` | `autonomous_static_analysis` |
| `batch`（legacy） | `batch_candidate_review` |

`state['limits']` 与 `task['limits']` 同步保存同一份硬预算；`resume` 先从
`state['limits']` 恢复预算。任务对象只描述"做什么、范围多大、预算多少"，
不包含漏洞事实，也不改变 keep 规则。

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
- `actor=router`：路由选择或要求澄清（`route.audit` 写入）。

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
python agent.py explore <elf> --seed 0x451a8 --seed 0x4f82c --task "重点复核这两个函数"
python agent.py auto "找命令注入" --binary <elf> --objective fast
python agent.py explore <elf> --task "完整复核命令注入" --objective accurate
```

`--seed` 可重复；启动时先对每个重点函数做一次 `decompile` 取证，再把结果交给模型。

`--objective` 只改变预算和提示倾向，不改变模型“自己选下一步工具”的机制：

| objective | 轮数 | 工具数 | 倾向 |
|---|---:|---:|---|
| `fast` | 4 | 12 | 先用 `candidate_queue` / `extract_chains` / `entry_role`，尽快收束 |
| `balanced` | 6 | 16 | 速度和证据深度折中 |
| `accurate` | 8 | 24 | 更完整的来源、链、可达性证据 |
| `maximum` | 10 | 32 | 最高预算；当前 pilot 里不一定比 balanced 更准 |

`auto` 是 `explore` 的一条命令入口；Mango 这类完整工具仍要显式 `--allow-mango`，
不会被 objective 自动打开。

`auto` / `explore` 还支持 `--time-budget`；预算不足时由
`agent_layer/cost_model.py` 在有限策略集里降档，而不是硬跑完整预算。

加上 `--plan` 会再用 `path_search.py` 在
`candidate_queue / classify_source / extract_chains / entry_role / decompile /
callers / mango_focused / mango_full` 的动作子集上穷举，给模型一条成本感知的
建议路径。它仍是**有限动作集上的 bounded search**，不是所有工具序列的数学全局最优。

当前 pilot policy：

```text
balanced：不用 plan（4/4，约 10.5s）
accurate：用 plan（4/4，约 11.6s）
```

`accurate --plan` 在 v3 中去掉了 seeded 场景的冗余 `candidate_queue`，比无 plan
更快且命中更好；其他档位传入 `--plan` 会记录 `plan_skipped`，不会把建议路径发给模型。

这还是 pilot；balanced 五轮 17/20，最近两轮都是 4/4，但早期有 3/4、2/4，
仍有方差。默认仍建议 balanced 无 plan，继续重复确认。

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

1. **失败工具不能重试**：`record()` 在执行前就把签名写进 `seen`，IDA/MCP 瞬断后无法再查同一请求。
2. **闸门地址来源偏宽**：成功反编译结果里的所有 `0x...`（包括每行地址）都会被视为"已观察"，
   能拦住编造地址，但拦不住在已观察文本内漫游；真正的约束仍是预算和范围。
3. **study / batch-study 不经过本循环**：`study_pipeline` 的 fact 阶段直接调用工具，batch 的
   `--method study` 也不走这里；如果目标是"所有模型工具调用都过闸门"，还需要单独接。

已修复并补了测试：

- batch 候选范围：`scope_addresses` 已纳入 `candidate.function.address` /
  `candidate.references[].address` / `references[].sink_address`，batch 新子任务也会应用配置里的
  `agent_tool_allowlist` / `agent_scope_addresses`；
- 闸门重试：重试决策会更新 `state['last_decision']`，重试 finish 校验失败也会写
  `rejected_finish`；
- `resume` 全拒：改为 `apply_handoff`，拒绝原因写入 `protocol_feedback`、轨迹和 `state.json`，
  不再把异常直接冒到 `main`；
- 报告：`report.json` 增加 `workflow` / `task_schema` / `limits`，`report.md` 显示工作流。

这些缺口记录在此，避免把"当前实现"误当成"已完成的安全边界"。

---

## 13. 测试

本目录的测试全部使用合成数据，不连接真实 IDA 或模型：

```powershell
python -m unittest discover -p "test_*.py"
```

覆盖：

- 闸门：未观察地址、范围地址、未知工具、allowlist 收窄、重复请求、部分拒绝、全部拒绝、关闭闸门；
- 任务：`agent-task/1` 构建、范围去重、非法 focus/workflow/地址/预算拒绝；
- 重试：同一轮带原因重试一次、第二次仍拒则放弃、重试 finish 审计；
- handoff：全拒写 feedback/轨迹、合法 finish 正常完成；
- 轨迹：model / gate / program 的步骤顺序、报告表格；
- 范围：CSV 解析、地址校验、再次 apply 不被旧 allowlist 拒绝、报告显示；
- 记忆：合并计数、幂等、写失败不影响运行、`past_runs` 进入 packet。
- 路由：显式/规则/模糊澄清、预算收敛、capability、模型草案不越权、`apply_to_state`。
- 评估：固定场景路由正确率、澄清率、工具面收敛、local_execute 违规为 0。

---

## 14. 路由 Agent（M2）

`route.py` 是单 Agent 前面的能力选择层，**只做规划，不执行工具**：

```text
自然语言任务 → 规则打分 → workflow + tool_allowlist + limits → agent-route/1
                                   ↓ 规则不确定
                            模型只生成 route 草案
                                   ↓
                  程序校验：未知 workflow / 越权工具 / 超预算全部拒绝
```

### 14.1 路由对象

```json
{
  "schema": "agent-route/1",
  "workflow": "batch_candidate_review",
  "goal": "批量检查所有 system 调用",
  "focus": "cmdi",
  "binary": "fw.elf",
  "address": null,
  "results": null,
  "scope_addresses": [],
  "tool_allowlist": ["decompile", "callers", "xrefs"],
  "limits": {"max_rounds": 6, "max_tool_calls": 16},
  "confidence": "high",
  "source": "rule",
  "reason": "规则匹配 ...",
  "requires_user_input": [],
  "candidates": [],
  "adjustments": []
}
```

### 14.2 三个 workflow

| workflow | 入口 | 必需输入 | 工具范围 |
|---|---|---|---|
| `candidate_review` | `review` | `--results` 或 `--address` | 只读核心工具（含链/来源/入口/端点/鉴权/flow/backward） |
| `autonomous_static_analysis` | `explore` | `--binary` | 核心工具（含链/来源/入口/端点/鉴权/flow/backward）+ `functions` / `string_page` / `candidate_queue` |
| `batch_candidate_review` | `batch` | `--binary` | 只读核心工具（含链/来源/入口/端点/鉴权/flow/backward，不含目录枚举） |

`mango` 和插件工具属于 `local_execute`，默认不属于任何 workflow；模型草案也不能把它们加进来。

### 14.3 规则优先

- 显式 `--workflow` 直接使用；
- 有 `--results` / `--address` 强倾向 `candidate_review`；
- “批量 / 每个 / 所有”等词倾向 `batch_candidate_review`；
- “自主 / 探索 / 寻找 / 扫描”等词倾向 `autonomous_static_analysis`；
- 分数并列、过低或缺少必需输入 → `requires_user_input`，不硬猜；
- 只有规则不确定时才调用模型草案；草案只能选 workflow / focus / reason，
  工具范围和预算由程序按 registry 填，超出配置上限的预算会被收敛。

### 14.4 CLI

```powershell
python agent.py route "批量检查所有 system 调用" --binary fw.elf
python agent.py route "审查候选" --results mango.json
python agent.py route "帮我看看" --binary fw.elf --model
```

`--model` 需要先配置模型；规则置信度高时不会调用模型。`route` 本身只输出计划，
不启动分析。把计划写入文件后，用 `--route` 交给对应工作流执行：

```powershell
python agent.py route "批量检查所有 system 调用" --binary fw.elf --write runs\route.json
python agent.py batch fw.elf --route runs\route.json

python agent.py route "审查候选" --results mango.json --write runs\review-route.json
python agent.py review --results mango.json --candidate 0 --route runs\review-route.json

python agent.py route "自主寻找命令注入" --binary fw.elf --write runs\explore-route.json
python agent.py explore fw.elf --route runs\explore-route.json
```

执行入口会先校验 route 的 workflow、binary/results 是否匹配，再把 task、limits、
tool_allowlist、scope_addresses 写入运行状态；batch 会把 route 预算收敛到每个候选的
`rounds_per_candidate` / `tools_per_candidate`。`--route` 不能和 `--tools` / `--scope` /
`--task` / `--max-rounds` / `--max-tools` 同时使用。

`candidate_review` 目前要求有 `--results`；只有地址的候选复核需要走 study 工作流，
该 dispatch 尚未接入。

---

## 15. 路由评估（M4）

`evaluation.py` 用固定场景比较“无路由单 Agent”和“路由 + 单 Agent”的协议差异，
不连接 IDA 或模型，也不评估真实漏洞质量：

```powershell
python -m agent_layer.evaluation
python -m agent_layer.evaluation --json --write runs\router-eval.json
```

当前基线（8 个场景）：

```text
route correct: 8/8
focus correct: 8/8
executable: 6
clarification required: 2
baseline tool surface: 19
avg tool reduction (executable): 2.00
local_execute violations: 0
```

对比口径：

- baseline：不给 workflow，允许全部 19 个内置只读工具，预算用全局上限；
- routed：使用 `agent-route/1` 的 workflow 工具面和收敛后的预算；
- 指标：路由正确率、focus 正确率、可执行率、澄清数、工具面收敛、`local_execute` 违规数；
- 这只能证明路由协议没有越权或明显跑偏，不能替代真实固件的 keep/证据回归。

### 15.1 候选队列覆盖

```powershell
python -m agent_layer.candidate_coverage --truth data/truth-ac15.json
```

当前 AC15 结果：

```text
candidate_count: 333
truth_count: 35
hit_count: 35
missing_count: 0
```

`candidate_queue(focus, offset, count)` 是分页的；覆盖脚本会按 `next_offset`
一直翻到最后一页，再从 cmdi / overflow 两个队列合并去重。

### 15.2 objective 对照

```powershell
python -m agent_layer.objective_eval --cases data/agent-objective-pilot.json
```

它会按 `fast` / `balanced` / `accurate` 逐例调用 `agent.py auto`，汇总：

```text
cmdi supported / total
negative supported / total
avg rounds
avg tool calls
avg seconds
```

当前 pilot 结果和限制见 `docs/2026-12-14-agent-objective-auto.md`。

评估结果还可以回灌到成本模型：

```python
from agent_layer import cost_model
estimates = cost_model.fit_from_file('runs/agent-objective-cmdi.json')
```

得到每档的实际平均耗时、工具数和 cmdi 命中率，作为后续估算的依据。
