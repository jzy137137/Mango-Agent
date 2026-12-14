# Agent objective 与 auto 入口（2026-12-14）

## 这次加了什么

新增一个粗粒度的执行目标：

```powershell
python agent.py auto "复核 formWriteFacMac 的 cmdi 证据" `
  --binary <httpd> --seed 0x451a8 --objective fast
```

`auto` 是一条命令入口，等价于：

```text
任务 → explore
```

`--objective` 有三档：

| objective | max_rounds | max_tool_calls |
|---|---:|---:|
| `fast` | 4 | 12 |
| `balanced` | 6 | 16 |
| `accurate` | 8 | 24 |

它只约束预算和提示倾向，**工具序列仍由模型根据证据自己选**。

Mango 这类完整工具仍然必须显式：

```text
--allow-mango
```

不会被 objective 自动打开。

## 在线验证

### handoff 冒烟

```text
运行目录：runs/explore-20261214-160457-ee9897
objective：fast
limits：max_rounds=4 / max_tool_calls=12
status：pending_model
evidence：functions、string_page、seed decompile
```

说明 `auto` 的参数归一化、objective 预算和 seed 取证都正常。

### fast 在线运行

```text
运行目录：runs/explore-20261214-160503-3b5846
objective：fast
status：completed
round：3
tool_calls：6
review：supported
```

模型实际调用：

```text
decompile(0x451a8)
extract_chains(0x451a8)
entry_role("formWriteFacMac")
classify_source("sub_2BA8C")
```

结论：

```text
formWriteFacMac 的 mac 请求参数
→ sub_2BA8C = request_getter
→ 未校验进入 doSystemCmd("cfm mac %s", v2)
→ handler 可达
→ supported（静态风险假设）
```

只用了 3 轮 / 6 次工具，说明 `fast` 目标能让模型优先用高价值工具，而不是从头做低层浏览。

## 现在的含义

已经有的：

```text
一句话任务 → auto → 模型自己选工具 → 证据 → 报告
objective 控制预算/倾向
```

### 三档 objective 的 pilot 对比

用 2 个 cmdi 真值 + 2 个非真值，每档跑一次：

| objective | cmdi supported | 非真值 supported | 平均轮次 | 平均工具 | 平均耗时 |
|---|---:|---:|---:|---:|---:|
| `fast` | 1 / 2 | 0 / 2 | 3.0 | 7.5 | 8.8s |
| `balanced` | 2 / 2 | 0 / 2 | 3.5 | 9.5 | 10.9s |
| `accurate` | 2 / 2 | 0 / 2 | 6.25 | 13.75 | 15.6s |

关键观察：

- `fast` 在 `formSetIptv` 上 4 轮 / 9 工具后 `budget_exhausted`，漏掉了这个 cmdi；
- `balanced` 用 15 个工具、15.7s 支持了 `formSetIptv`；
- `accurate` 也支持了两个 cmdi，但没有增加命中，只增加了轮次和工具；
- 两个非真值在三档下都没有被报成 supported。

所以在这个 pilot 里，**`balanced` 的性价比最好**；`fast` 适合快速筛查，
`accurate` 适合高价值候选的深度复核。

这不是完整评估：只有 2 个 cmdi 真值、2 个非真值，每档只跑一次。

### 四档 objective 在 4 个 cmdi 真值上的对比

使用 `data/agent-objective-cmdi.json`，4 个 cmdi 真值，每档跑一次：

| objective | cmdi supported | 平均轮次 | 平均工具 | 平均耗时 |
|---|---:|---:|---:|---:|
| `fast` | 3 / 4 | 2.25 | 6.5 | 8.9s |
| `balanced` | **4 / 4** | 3.5 | 9.0 | 10.5s |
| `accurate` | 3 / 4 | 5.25 | 8.5 | 16.8s |
| `maximum` | 2 / 4 | 8.5 | 18.75 | 20.9s |

这轮的结果很关键：

- `balanced` 4/4，成本只比 `fast` 高一点；
- `fast` 和 `accurate` 都漏了 `formSetIptv`；
- `maximum` 预算更大，反而只命中 2/4；模型在更长预算下更容易停在
  `insufficient_evidence`，不是“预算越大越准”；
- 四档都出现了非单调现象，所以默认档位不能只看预算大小。

目前这个 4 个 cmdi 样本上，`balanced` 是最稳的默认值。

### 5 个非真值的补充对照

对 5 个非真值函数，`balanced` / `accurate` 各跑一次：

| objective | 非真值 supported | 平均轮次 | 平均工具 | 平均耗时 |
|---|---:|---:|---:|---:|
| `balanced` | 0 / 5 | 4.0 | 9.2 | 10.9s |
| `accurate` | 0 / 5 | 2.2 | 6.4 | 8.9s |
| `fast` | 0 / 5 | 1.8 | 5.6 | 5.5s |
| `maximum` | 0 / 5 | 4.4 | 11.2 | 12.8s |

合并当前 pilot：

```text
balanced：4 / 4 cmdi，0 / 5 非真值
accurate：3 / 4 cmdi，0 / 5 非真值
```

这不是完整精确率，但至少在这 9 个样例上没有出现“非真值被硬报 supported”。
经验成本记录写在 `data/agent-objective-costs.json`。

### 成本模型与 time-budget

新增 `agent_layer/cost_model.py`：

```text
profile estimate: seconds / tool_calls / coverage
strategy portfolio: quick_static / balanced_static / deep_static / maximum_static
                    / mango_focused / mango_full
```

`auto` 和 `explore` 支持：

```powershell
python agent.py auto "找命令注入" --binary httpd `
  --objective accurate --time-budget 12
```

当预算低于目标档位的估算时，会按有限策略集降档，例如：

```text
accurate + 12s → balanced
```

这是**有限策略集上的成本选择**，不是对所有可能工具序列做数学全局最优搜索。

### review / batch objective 验证

`review` 用匹配当前 IDA 的 Mango 结果做了 handoff + 在线 fast：

```text
objective：fast
limits：4 轮 / 12 工具
status：completed
round：2
tool_calls：5
review：insufficient_evidence
```

模型实际调用了 `classify_source`、`extract_chains`、`entry_role`、`callers`，
没有因为“候选是 Mango 报的”就直接支持。

`batch --collect-only --objective fast` 也验证通过：

```text
discovered：72
rounds_per_candidate：3
tools_per_candidate：8
status：ready
```

说明 batch 的 objective 能落到每个候选的预算，不调用模型。

### Mango focused / concise 验证

```powershell
python agent.py analyze <httpd> --category cmdi `
  --sink doSystemCmd --concise --timeout 300
```

结果：

```text
status：partial
partial：true
closures：30
耗时：约 5 分钟
```

作为对照，之前完整 cmdi Mango 跑了 30 分钟并超时、留下 82 条候选。
focused 模式没有完整跑完，但显著缩短了时间，并且 partial 结果可以继续使用。

### bounded 路径搜索

`auto` / `explore` 支持：

```powershell
python agent.py auto "找命令注入" --binary httpd `
  --objective balanced --time-budget 15 --plan
```

`path_search.py` 会在有限动作集上穷举：

```text
candidate_queue / classify_source / extract_chains / entry_role
/ decompile / callers / mango_focused / mango_full
```

按 objective 和 time budget 选一组动作，作为 packet 里的建议路径。
模型可以按证据修正，不会被强制锁死。

这仍然是 **有限动作集上的穷举**，不是对所有可能工具序列的数学全局最优。

### 运行指标

API 运行现在会在 `state.json` 和报告中记录：

```text
elapsed_seconds
time_to_first_evidence_seconds
model_rounds
tool_calls
failed_tool_calls
human_interventions
```

其中 API 模式的人工介入记为 0，handoff 模式记为 1。这样“调用工具更快”
就有了可比较的指标，而不是只靠体感。首次证据指标不把启动时的
`functions` / `string_page` 目录枚举算进去，只看第一次真正的分析工具结果。

#### plan v1 对照结果（negative）

在 4 个 cmdi 真值上跑 `--plan`：

| objective | 无 plan 命中 | 有 plan 命中 | 无 plan 平均耗时 | 有 plan 平均耗时 |
|---|---:|---:|---:|---:|
| `balanced` | 4 / 4 | **2 / 4** | 10.5s | 11.0s |
| `accurate` | 3 / 4 | **2 / 4** | 16.8s | 16.8s |

这轮 plan 没有带来收益，反而下降了。原因是：

- planner 推荐的路径偏向 `classify_source → extract_chains → entry_role`；
- 没有把 `decompile` / `callers` 的深度复核放进建议；
- 模型比较听话地跟着建议走，`formSetIptv` 这种需要继续看下游包装函数的候选反而被提前收束。

所以 `--plan` 目前标记为**实验功能**，不作为默认。  
这也说明“全局最优”不能只看静态工具成本，还要考虑模型执行策略带来的行为偏差。

#### plan v2：加入 callers/decompile 后

planner 改成 balanced/accurate 也必须考虑 `callers` / `decompile`，
并把提示从“按顺序执行”改成“当检查清单，可偏离”。

| objective | 无 plan 命中 | plan v2 命中 | 无 plan 平均耗时 | plan v2 平均耗时 |
|---|---:|---:|---:|---:|
| `balanced` | 4 / 4 | 3 / 4 | 10.5s | 13.3s |
| `accurate` | 3 / 4 | **4 / 4** | 16.8s | 20.2s |

这版结果说明：

- plan 对 `accurate` 有帮助，补回了 `formSetIptv`；
- 但对 `balanced` 仍然有害，说明计划约束会压掉一部分自由探索；
- 不是所有 objective 都适合 plan。

当前建议：

```text
balanced：默认不用 --plan
accurate：高价值候选可以试 --plan
```

代码已经按这个 pilot policy 收紧：只有 `accurate` 会真正生成 plan，
其他档位传入 `--plan` 会写 `plan_skipped`，不会把建议路径发给模型。

#### plan v3：去掉 seeded 的冗余 candidate_queue

seeded 场景已经有目标函数，planner 不再把 `candidate_queue` 放进建议。
accurate 重跑 4 个 cmdi 真值：

| 配置 | cmdi 命中 | 平均轮次 | 平均工具 | 平均耗时 |
|---|---:|---:|---:|---:|
| accurate 无 plan | 3 / 4 | 5.25 | 8.5 | 16.8s |
| accurate plan v2 | 4 / 4 | 6.75 | 14.0 | 20.2s |
| accurate plan v3 | **4 / 4** | 3.5 | 9.5 | **11.6s** |

这版终于把 plan 变成了正收益：命中从 3/4 到 4/4，耗时从 16.8s 降到 11.6s。

当前推荐：

```text
balanced：不用 plan（4/4，10.5s）
accurate：用 plan（4/4，11.6s）
```

### 4+5 重复结果：方差很大

用 `data/agent-objective-4plus5.json` 又重复了一轮：

| 配置 | 第一轮 cmdi | 重复轮 cmdi | 非真值 | 平均耗时 |
|---|---:|---:|---:|---:|
| `balanced` 无 plan | 4 / 4 | 3 / 4 | 0 / 5 | 12.1s |
| `accurate` + plan | 4 / 4 | 2 / 4 | 0 / 5 | 12.8s |

两轮都出现 `formSetIptv` 漏报；accurate plan 第二轮还漏了
`formWriteFacMac`。这说明：

- 单次 4/4 不能当成稳定结论；
- plan v3 的收益在这轮没有复现；
- 目前更可靠的结论是“非真值不容易误报”，而不是“真值稳定全中”。

因此 plan 仍只算实验策略，默认 balanced 无 plan 仍是保守选择。

### wrapper 提示的小实验

失败分析发现 `formSetIptv` 的链里出现了 `sub_B00FC` / `sub_B02E8` 包装函数，
模型常常因为 `function_at` 未观察地址被拒而停在 `insufficient_evidence`。

现在 `request_packet` 会在 extract_chains 结果里看到未解析 wrapper 时提醒：

```text
先 function_by_name(wrapper)，再 decompile 返回地址；
不要对未观察地址调用 function_at。
```

balanced 复跑 4 个 cmdi：

```text
formWriteFacMac：insufficient（被 wrapper/flow 线索分散）
formSetSambaConf：supported
formsetUsbUnload：supported
formSetIptv：supported
→ 3 / 4
```

`formSetIptv` 被补上了，但 `formWriteFacMac` 又漏了。说明提示只能局部改善，
还没有解决方差；下一步要让 nudge 更克制，并修复模型对 `entry_role` 参数的误用。

### 参数提示与 balanced 复跑

失败分析还发现模型把地址传给了 `entry_role`：

```text
entry_role({"address": "0x451a8"}) → 参数错误
```

提示词已经明确：

```text
classify_source(name), entry_role(name) 接收函数名，不接收地址
```

此后 balanced 连续两轮复跑 4 个 cmdi：

```text
r4：4 / 4
r5：4 / 4
```

合并之前的三轮：

```text
balanced：4/4、3/4、2/4、4/4、4/4 → 17 / 20
```

这是正向信号，但还需要更多重复，不能只用两轮连续 4/4 就宣称稳定。

### stability guard

针对“模型过早 insufficient / 跳过关键本地工具”，新增 guard：

```text
autonomous + objective 运行：
  finish 前必须有成功的 extract_chains 和 entry_role
  supported 还必须有成功的 classify_source
  缺少时在 packet 中提示，并在 validate_finish 拒绝
```

guard 下 balanced 连续三轮 4 个 cmdi：

```text
第 1 轮：4 / 4
第 2 轮：4 / 4
第 3 轮：3 / 4（formWriteFacMac budget_exhausted）
```

5 个非真值：

```text
0 / 5 supported
```

三轮都满足：

```text
至少 3/4 cmdi supported
非真值 0/5 误报
```

guard 提高了工具约束，但还没有把 4/4 变成 100% 稳定；
`formWriteFacMac` 偶尔会在预算边缘耗尽。

### 第三轮重复：仍然不稳定

再跑一轮 4 个 cmdi 真值：

| 配置 | 三轮回合 | 三轮合计 | 平均耗时 |
|---|---|---|---:|
| `balanced` 无 plan | 4/4、3/4、2/4 | 9 / 12 | 约 11.3s |
| `accurate` + plan | 4/4、2/4、3/4 | 9 / 12 | 约 13.5s |

结论比之前更保守：

- 没有“稳定 4/4”的配置；
- balanced 和 accurate plan 三轮都是 9/12；
- balanced 更便宜，所以仍是默认；
- 非真值重复没有出现 supported，但仍只是小样本；
- plan 的收益没有稳定复现，不能默认开启。

还没有的：

```text
1. 完整 4 个 cmdi + 5 个非真值的重复对照
2. 真正的全局最优搜索（现在是有限策略集的 bounded search）
```

## 结论

这版完成的是：

```text
“给一个任务和一个目标，模型在有限预算里选择取证路径”
```

不是：

```text
“模型保证找到全局最优路径”
```

下一步是把 review/batch objective、Mango focused/concise 和 4+5 重复对照
补齐，再决定默认档位。
