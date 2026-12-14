# Agent 在线 DeepSeek 首轮验证记录

> 日期：2026-12-14  
> 分支：`agent/online-deepseek`（基于 `codex/statement-taint` 的干净 worktree）  
> 目标：验证“模型在挖漏过程中主动调用已有分析工具”，而不是只做最后 fact 校验。

## 1. 这轮改了什么

在 `mango-sync` 的 clean 分支上新增了三个只读本地分析工具，并接入 agent 循环：

| 工具 | 作用 | 背后模块 |
|---|---|---|
| `extract_chains(address)` | 对一个函数运行当前链引擎 | `statement_taint` / `ctree_taint` |
| `classify_source(name)` | 分类请求 API / 配置 API / 未知 | `source_catalog` |
| `entry_role(name)` | handler / handler_callee / unreachable | `entry_chain` |

配套修改：

- `agent.IDA.execute()` 识别本地工具，仍然走地址校验、SHA256 校验和证据账本；
- `agent_layer/gate.py` 把本地工具加入 known tools，并把 `extract_chains` 加入地址来源检查；
- 提示词明确要求：对候选函数先 `extract_chains`，再 `entry_role`，不能只靠 `decompile` 下结论；
- 提示词限制每轮最多 4 个工具请求；只有调用点地址时先 `function_at`；
- `validate_finish` 允许省略 `next_steps`（默认空列表），避免最后一个有效结论因为格式小问题被白白拒掉；
- `extract_chains` 会先尝试把调用点地址解析到函数起点，再运行链引擎。

## 2. 环境

- DeepSeek：`https://api.deepseek.com` / `deepseek-chat`，走本地 7897 代理；
- IDA：`http://127.0.0.1:13337/mcp`，当前加载 AC15 `httpd`；
- 目标：`D:\chatgpt\ac15-reference\squashfs-root\bin\httpd`；
- 配置和 DPAPI key 从旧的 `mango-agent` 复制到 `mango-sync`（均为 gitignore，不提交）。

## 3. 第一次运行：没有主动用本地工具

运行目录：`runs/explore-20261214-132958-ebe328`

- 4 轮，10 次工具调用；
- 模型只用了 `functions` / `string_page` / `xrefs` / `function_by_name` / `decompile`；
- 找到 `TendaTelnet` 和 `sub_A620C` 两个命令注入线索；
- 最后一轮提交 `finish`，但缺 `next_steps`，被协议拒绝，状态 `budget_exhausted`。

结论：只把工具写进提示词还不够，模型会优先走熟悉的低层查询；需要更明确的流程指令和协议容错。

## 4. 第二次运行：模型主动调用已有工具

运行目录：`runs/explore-20261214-133050-1788a5`

任务明确要求：对候选函数先 `extract_chains`，再 `entry_role`，不要只靠 `decompile`。

- 6 轮，13 次工具调用；
- 模型调用：
  - `extract_chains(0xa6378)`、`entry_role("sub_A620C")`
  - `extract_chains(0x4f8ec)`、`entry_role("TendaTelnet")`
- 其中一轮请求了 5 个工具，被 1–4 限制拒绝；模型下一轮改成 4 个，继续执行；
- 最终状态：`completed`，结论 `insufficient_evidence`。

模型给出的两个候选：

1. `TendaTelnet` @ `0x4f8ec`  
   `GetValue("lan.ip", v2)` → `doSystemCmd("telnetd -b %s &", v2)`，未转义；  
   `entry_role` 判定为 `handler` 可达；但 `extract_chains` 返回 0 条链。

2. `sub_A620C` @ `0xa6378`  
   `GetValue("usb.samba.user", s)` → `sprintf(..., s)` → `system(v2)`；  
   `entry_role` 判定 `unreachable`；`extract_chains` 也返回 0 条链。

模型没有把这两个点报成 supported，而是明确写了：

- 配置来源是否可由外部写入未取证；
- `doSystemCmd` 实现是否真的转发给 shell 未取证；
- `sub_A620C` 可达性不支持。

这说明“模型主动查工具 → 根据工具结果调整结论”的闭环已经跑起来了。

## 5. 第三轮：完整 agent 框架 + 路由 + 本地工具

合并 M1–M4 后，用 `route` 生成计划，再用 `explore --route` 执行：

```text
运行目录：runs/explore-20261214-133740-c72234
route：autonomous_static_analysis（rule, high）
route tool_allowlist 已包含 extract_chains / classify_source / entry_role
```

模型在这一轮实际用了：

- `classify_source("websGetVar")` → `request_api`
- `classify_source("GetValue")` → `config_api`
- `decompile(0xa620c)` 确认 `sub_A620C` 函数起点
- `extract_chains(0xa620c)` → 0 条链
- `entry_role("sub_A620C")` → `unreachable`

这说明 `classify_source` 已经能帮模型把“配置来源”和“请求来源”分开。

但这一轮在模型第 5 次请求时连续 3 次连接失败，状态变成 `model_error`，没有走到 finish。  
失败记录在 `network-events.json`，当前 DeepSeek/代理不可用，属于外部连接问题，不是 agent 逻辑问题。

## 6. 第四轮：8 轮 / 24 工具，完成

代理问题定位后，直接连接 DeepSeek 可用（Windows 系统代理 7897 的 TLS 握手坏了，直连正常）。
代码改为：`llm_proxy` 为空时显式绕过系统代理直连；`test-model` 恢复 `connected`。

运行目录：`runs/explore-20261214-134752-11040a`

```text
route：autonomous_static_analysis（rule, high）
round：6
tool_calls：21
status：completed
```

模型实际调用：

- `extract_chains(0x3d818)`、`extract_chains(0xa6378)`
- `entry_role("sub_3D6E0")`、`entry_role("TendaTelnet")`、`entry_role("sub_A620C")`
- `callers(0x4f82c)`、`callers(0xa620c)` 交叉确认可达性
- 低层 `decompile` / `xrefs` / `strings` 作为补充

最终给出两个 finding，均为 `insufficient_evidence`：

1. `TendaTelnet`：`GetValue("lan.ip")` 拼入 `doSystemCmd("telnetd -b %s &")`，handler 可达，但配置来源外部可控性未证明；
2. `sub_A620C`：`GetValue("usb.samba.user")` 经 `sprintf` 拼入 `system`，但 `entry_role` 判定 unreachable。

这轮模型没有调用 `classify_source`，说明提示词/行为仍有波动；但 `extract_chains` / `entry_role` 已经稳定进入发现流程。

## 7. 第五轮：source_classes 让模型修正结论

运行目录：`runs/explore-20261214-140118-e3ce82`

```text
status：completed
round：6
tool_calls：22
```

这轮 `extract_chains` 已经开始返回 `source_classes`：

```text
extract_chains(0x61934)
→ sub_2BA8C: request_getter
```

模型据此把 `formSetSpeedWan` 判断为：

```text
请求参数 → sprintf → bof 类 sink
doSystemCmd 的实参是常量/整型
→ cmdi 不支持（contradicted）
```

另一个候选 `TendaTelnet`：

```text
GetValue("lan.ip") → doSystemCmd("telnetd -b %s &")
GetValue 是 config_api，不是 HTTP 请求源
→ 外部可控性未证实（insufficient_evidence）
```

这一轮模型同时用到了 `classify_source`、`extract_chains`、`entry_role`，
并且会根据 `source_classes` 修正自己最初过宽的 cmdi 假设。

## 8. 第六轮：candidate_queue 找到已知 CVE 函数

运行目录：`runs/explore-20261214-142259-b05836`

```text
status：completed
round：6
tool_calls：17
```

这一轮让模型先用 `candidate_queue('cmdi')` 取调用者队列，再分析前几个候选。
模型实际调用：

```text
candidate_queue('cmdi')
classify_source('GetValue') / classify_source('sub_2BA8C')
extract_chains(0x4f82c) / extract_chains(0x451a8)
entry_role('formWriteFacMac') / entry_role('TendaTelnet')
callers(...)
```

关键结果：

| 函数 | 结论 | 依据 |
|---|---|---|
| `formWriteFacMac` @ `0x451a8` | **supported** | `sub_2BA8C` 判定为 `request_getter`，`extract_chains` 得到 mac 请求参数 → `doSystemCmd("cfm mac %s")` 的链，`entry_role` 为 handler |
| `TendaTelnet` @ `0x4f82c` | insufficient_evidence | `GetValue` 判定为 `config_api`，配置值不是直接请求源 |
| `formMfgTest` @ `0x4478c` | contradicted | `doSystemCmd` 参数是硬编码常量 |

`formWriteFacMac` 正好在 AC15 的 35 个 CVE 真值函数里：

```text
formwritefacmac → CVE-2024-2812
```

这是第一次由 agent 主动用 `candidate_queue` + `classify_source` + `extract_chains` +
`entry_role` 找到并支持一个已知 CVE 函数的候选链。它只说明“这一条样例有效”，
不代表整个 35 个 CVE 的召回/精确率已经达标。

## 9. 候选队列覆盖：333 个候选，35/35 真值

`candidate_queue` 改成 `offset / count` 分页后，新增覆盖检查：

```powershell
python -m agent_layer.candidate_coverage --truth data/truth-ac15.json
```

当前 AC15 结果：

```text
cmdi 队列：72
overflow 队列：294
合并去重：333
truth：35
hit：35
missing：0
```

这也是一个实际修复：

- 之前 `candidate_queue` 只返回前 60 个，只命中 11/35；
- 分页后能拿全 333 个候选，35 个 CVE 真值函数全部在队列里；
- 模型可以用 `next_offset` 继续翻页，不会一次被 300 条结果淹没。

下一步可以在这个全集上抽样跑 agent，看“候选在不在队列里”之外，
agent 能不能把候选判成正确的 review 状态。

## 10. 这轮暴露的问题

1. **链引擎不认 `GetValue` 这类配置来源**  
   `extract_chains` 在两处都返回 0 条链；模型只能把它当作“规则链未确认”，无法得到配置来源的链证据。  
   这是规则层/来源分类的缺口，不是 agent 的错。

2. **调用点地址和函数起点不一致**  
   模型拿 `xrefs` 返回的调用点地址直接调 `extract_chains`；这次 `function_at` 返回的仍是调用点地址，没有真正回到 `0x4f82c`。  
   本地工具已经尝试解析，但 IDA 插件的 `function_at` 行为需要再核对。

3. **每轮 5 个请求被拒**  
   1–4 的限制是硬约束，模型会偶尔超；提示词已加“最多 4 个”，后续还要看是否稳定。

4. **`next_steps` 缺失导致最后一轮被拒**  
   已改为可选，默认空列表；这是协议容错，不改变证据要求。

## 11. 下一步

1. 用 `candidate_queue` 做 35 个 CVE 真值的候选覆盖检查，再跑小规模在线对比；
2. 继续验证 `classify_source` 的稳定性，必要时加协议约束；
3. 给 `extract_chains` 补上配置来源/`GetValue` 的链证据，或明确返回“规则引擎不支持该来源”的结构化原因；
4. 用同样的在线 DeepSeek 方式跑 `candidate_review` / `batch`，对比纯规则和 agent 的发现差异；
5. 确认旧 `mango-agent` worktree 的清理方式（当前 `mango-sync` 依赖它的 `.git`，不能直接删除）。
