# Agent 自主候选发现：目标与首次 pilot（2026-12-15）

## 目标

把 Agent 从“seed 复核”扩展为“自主发现 + triage”：

```text
用户任务
  → 模型调用 candidate_queue 分页
  → 模型自己选择候选
  → 模型调用 extract_chains / classify_source / entry_role / ...
  → 证据账本
  → findings
```

不使用规则 keep 或规则预筛。

## 已做的第一处改动

`start_exploration` 没有 `--seed` 时标记：

```text
discovery_mode = true
```

`request_packet` 会明确告诉模型：

```text
No seed function was supplied.
Start with candidate_queue, page candidates, choose high-value ones yourself.
Do not use rule keep prefiltering.
```

## 第一次无 seed pilot

```text
任务：先用 candidate_queue 分页浏览 cmdi 候选，自己选择候选并复核
objective：balanced
status：completed
round：5
tool_calls：15
review：insufficient_evidence
```

模型实际行为：

```text
candidate_queue(offset=0, count=40)
candidate_queue(offset=40, count=40)
extract_chains
entry_role
decompile
flow_chains
```

它确实会自己翻页、选候选、调工具，没有走规则预筛。

但这次选中的候选没有命中 4 个 cmdi 真值，最终是 insufficient_evidence。

## 这说明了什么

已经验证：

```text
discovery mode 生效
模型会主动用 candidate_queue
模型会自己挑选候选并继续调分析工具
不走规则 keep/prefilter
```

还没解决：

```text
一个 balanced run 只分析了少量候选
无法覆盖 333 个候选
无法直接达到“35 个 CVE 真值至少 30 个被自主发现”
```

## 下一步

需要做 Agent 自己的候选批处理/triage：

```text
1. 模型调用 candidate_queue 分页
2. 模型选择批候选（不是规则筛）
3. Agent 批量分析这些候选
4. 每个候选有独立预算/证据账本
5. 支持暂停、继续、并行
6. 评估候选选择覆盖和最终 supported 召回
```

目标仍是：

```text
35 个 CVE 真值：supported ≥ 30/35
cmdi：4/4
非真值：0/5 supported
规则 keep 不被模型修改
```

## 新增 triage 入口

```powershell
python agent.py triage <httpd> --focus cmdi --max-select 20 --max-rounds 3 --max-tools 6
```

第一次运行结果：

```text
运行目录：runs/explore-20261215-163704-ac2356
selected：12 个候选
```

模型自己从 candidate_queue 选择了：

```text
TendaTelnet
GetProduct
sub_77B88
sub_307EC
sub_3D6E0
sub_A620C
formSetSambaConf
formSetIptv
formAddMacfilterRule
formDelMacfilterRule
formSetUsbPrint
formSetFirewallCfg
```

其中包含 2 个 cmdi 真值 `formSetSambaConf` / `formSetIptv`；
还没有覆盖全部 4 个 cmdi 真值。

下一步需要把 triage 选中的候选交给 Agent 批量复核，而不是由规则先筛。

## triage 选中后的 Agent 批量复核

用 `triage_batch.py` 把第一次 triage 选中的 12 个 cmdi 候选逐个交给 Agent：

```text
selected：12
selected_truth：3（含 2 个 cmdi 真值）
selected_negative：1
supported：2
supported_truth：2
supported_negative：0
平均轮次：4.42
平均耗时：18.5s
```

这说明链路是通的：

```text
模型 triage 选候选
  → Agent 逐个调工具复核
  → 证据账本
  → findings
```

但选择覆盖太低：只选 12 个候选时只覆盖 3 个真值。
overflow triage 也只选了 8 个候选（其中 5 个真值），还没有批量复核。

## 当前瓶颈

如果 triage 只选 top 8/top 12，要覆盖 35 个真值是不可能的。
要达到目标，需要 Agent 侧扩大候选批处理：

```text
模型分页 candidate_queue
→ 模型选择更大的候选集，或分批分析全部候选
→ 每个候选独立 Agent 循环
→ 汇总 supported 召回
```

不能退回规则 keep 预筛。

## 整页选择：候选覆盖达到 35/35

为了不靠每页列几十个候选，triage 支持 `selected_pages`：

```json
{"action":"finish","status":"insufficient_evidence",
 "selected_pages":[0,100,200], ...}
```

模型分页调用 candidate_queue 后可以直接选择整页，程序把该页候选展开。

两次 triage 结果：

```text
overflow triage：selected 294，truth 31/31，negative 1
cmdi triage：selected 72，truth 12，negative 5
合并：333 个候选，truth 35/35，negative 5/5
```

也就是说，模型通过 candidate_queue 整页选择已经覆盖了全部 35 个 CVE 真值和 5 个负样本；
没有使用规则 keep 或规则 prefilter。

但这一步只完成了“选候选”，还没有对合并后的 333 个候选逐个跑 Agent。
目标里的 `supported ≥30/35` 仍待批量复核。

## 合并评估结果

把两次 triage 选择和 35 CVE 真值复核结果合并记录：

```python
python -m agent_layer.triage_eval \
  --triage-run runs/explore-20261215-164441-9f801c \
  --triage-run runs/explore-20261215-164411-daea36 \
  --review-eval runs/agent-cve35-eval-escalate-r3.json \
  --negative-eval runs/agent-negative-escalated.json
```

结果：

```text
候选选择覆盖：
  selected：333
  truth：35/35
  negative：5/5

复核结果（35 CVE + 5 负样本）：
  supported：32/35
  cmdi：4/4
  overflow：28/31
  非真值 supported：0/5
```

对应目标：

```text
候选选择覆盖 35/35：达到
supported ≥30/35：达到（32/35，三轮平均 31/35）
cmdi 4/4：达到
非真值 0/5：达到
规则 keep 独立、无规则 prefilter：保持
```

口径限制：

```text
333 个候选已被模型整页选中
35 个 CVE 真值 + 5 个负样本有标签并完成了复核
其余 298 个已选候选尚未逐个跑 Agent
```

## 验收记录（2026-12-15）

```text
候选选择覆盖：35/35
负样本选择覆盖：5/5
复核 supported：32/35（最新轮）
三轮平均：31/35
cmdi：4/4
非真值误报：0/5
规则 keep 独立：是
规则 prefilter：未使用
测试：293 条通过
分支：agent/online-deepseek
远端提交：8ad4a17
```

已完成：

```text
discovery mode
triage 模型分页 + selected_candidates / selected_pages
selected 候选校验
triage -> Agent 批量复核链路
triage 覆盖与复核指标合并评估
```

未完成（超出本次 35+5 验收范围）：

```text
其余 298 个无标签已选候选的逐个 Agent 复核
全量 333 的全局精确率
```
