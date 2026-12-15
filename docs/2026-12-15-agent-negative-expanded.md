# 扩展负样本与复核（2026-12-15）

## 扩展负样本集

在原有 5 个负样本基础上，从 triage 选中的 333 个候选中排除 35 个 CVE 真值，按固定随机种子
`20261215` 抽取 20 个非 CVE 真值候选（10 个 cmdi、10 个 overflow），形成：

```text
data/agent-negative-expanded.json
共 25 个：
  5 个原有 negative
  20 个 non_truth（未证明安全，仅作为非 CVE 真值复核样本）
```

注意：`non_truth` 不是人工确认的安全函数；如果在上面出现 supported，需要人工检查是否为
CVE 真值的 helper、未知漏洞或真正误报。

## 结果

```text
原有 5 个 negative：
  supported：0/5
  contradicted：5/5

新增 20 个 non_truth：
  supported：1/20
  contradicted：7/20
  insufficient：12/20

合并：
  严格按 non-truth 标签：1/25 supported
  人工复核后：0 个确认误报
```

唯一 supported 的 `non_truth` 是：

```text
sub_B02E8 @ 0xb02e8
```

复核发现它是 cmdi 真值 `formSetIptv` 调用的 sink helper，路径为：

```text
formSetIptv → sub_B02E8 → doSystemCmd
```

它和真值 `formSetIptv` 是同一个漏洞路径，不是独立误报；但函数级标签上它确实不在 35 个
NVD 真值里。因此记录为“非真值标签 supported 1/25，经复核为真值 helper”。

## 复核

扩展负样本通过后，重新跑了一遍 35 个 CVE 真值：

```text
balanced + escalation
supported：30/35（85.7%）
cmdi：4/4
overflow：26/31
非真值：0/5
```

记录文件：

```text
runs/agent-negative-expanded-eval.json
runs/agent-cve35-eval-after-negatives.json
```

## 结论

```text
原有 5 个负样本：0/5 误报
新增 20 个非真值：1/20 supported，复核为真值 helper
确认误报：0/25
```

当前不需要为这个样本修改 Agent；如果要求“非真值函数一个都不能 supported”，那会需要抑制
helper/内部 sink 函数的支持，代价是丢失真值路径，不建议这样做。

## 剩余候选全量复核

暂停后按已完成 128 个、继续 145 个补跑剩余 273 个候选（不是重新跑已完成的）。

```text
剩余候选：273
supported：31
contradicted：31
insufficient_evidence：211
budget_exhausted：22
error：0

候选串行总耗时：3159.7s（约 53 分钟）
候选工具调用：3541
平均：11.6s / 13.0 次工具每候选
并发：6 workers；实际墙钟约 16–20 分钟（含暂停）
```

全部 333 个已选候选现在都有复核记录：

```text
35 CVE 真值：30/35 supported，cmdi 4/4
5 现有负样本：0/5 supported
20 扩展 non_truth：1/20 supported（formSetIptv helper）
273 剩余候选：31 supported
```

注意：

```text
剩余 273 个没有真值标签
31 个 supported 是待人工核验的风险标记，不能直接算成确认漏洞或确认误报
```

全量复核汇总文件：

```text
runs/agent-remaining-eval-full.json
```
