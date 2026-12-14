# AC15 35 个 CVE 真值全量评估（2026-12-14）

## 口径

评估的是 **函数级 CVE 真值召回**，不是自动给 finding 标 CVE 编号。

- 真值来源：`data/truth-ac15.json`，35 个 NVD 点名的函数；
- 类型来源：`data/truth-ac15-types.json`；
- 每例先用 `candidate_queue` 解析到函数地址，再作为 `--seed`；
- 每一例运行 `auto`，`objective=balanced`，带 stability guard；
- 模型判定 `supported` 记为命中；
- `insufficient_evidence` / `contradicted` 记为未命中；
- 共 35 例，每例一次。

二进制：

```text
D:\chatgpt\ac15-reference\squashfs-root\bin\httpd
SHA256 e9d1b92527c57f24d141fa10a7377237de66a9c4f9c1b83223adfa8f1f1db11d
```

## 总结果

```text
真值函数：35
supported：17
insufficient_evidence：18
contradicted：0
函数级召回：17 / 35 = 48.6%
```

候选队列覆盖是另一回事：

```text
候选队列覆盖：35 / 35 = 100%
```

也就是说：所有真值都在候选里，但 agent 只支持了其中 17 个。

## 按漏洞类型

| 类型 | 真值数 | supported | 召回 |
|---|---:|---:|---:|
| cmdi | 4 | 2 | 50.0% |
| overflow | 31 | 15 | 48.4% |
| 全部 | 35 | 17 | 48.6% |

cmdi 命中：

```text
formWriteFacMac
formSetSambaConf
```

cmdi 未命中：

```text
formSetIptv
formsetUsbUnload
```

## 运行成本

```text
总耗时：约 453s（约 7.5 分钟）
平均每例：约 13s
平均工具调用：约 11.7
模型总工具调用：约 410
```

3 例 `budget_exhausted`：

```text
formSetSpeedWan
formWifiWpsOOB
GetParentControlInfo
```

## 结论

```text
候选覆盖：很好（35/35）
Agent supported 召回：一般（17/35，48.6%）
```

这个结果比之前“4 个 cmdi 小样本”乐观很多，说明：

- 定向小样本不能代表全量；
- overflow 类型上 agent 的支持率同样只有约一半；
- 大量未命中是 `insufficient_evidence`，而不是 `contradicted`；
- 需要继续做失败分析，而不是只优化 prompt。

## 下一步

1. 对 18 个未命中按原因分类：
   - 预算耗尽
   - 未解析 wrapper
   - 未调用关键工具
   - 工具结果不足
2. 选择 3–5 个未命中做单例复盘；
3. 再评估是否值得调 budget / stability guard / wrapper prompt；
4. 跑第二轮全量，比较是否稳定提升。

## 第二轮：准确率改进

第一轮失败分析后做了四项改动：

```text
1. 大结果保留头尾，不再只留开头
2. 单条观察上限 7000 → 9000
3. 本地 max_evidence_chars 18000 → 24000
4. 明确静态 supported 口径：
   - cmdi：request 源 + shell sink + reachable handler 即可支持
   - overflow：request 源 + unsafe copy/format sink + reachable handler 即可支持
     精确长度/利用证明不是必须，但未验证边界写入 missing_evidence
```

同时保留 stability guard：

```text
must see successful extract_chains + entry_role
supported additionally requires classify_source
```

### balanced 第二轮

```text
真值：35
supported：27
insufficient：8
recall：27 / 35 = 77.1%

cmdi：4 / 4
overflow：23 / 31
```

比第一轮：

```text
17 / 35 → 27 / 35
cmdi 2 / 4 → 4 / 4
overflow 15 / 31 → 23 / 31
```

5 个非真值：

```text
0 / 5 supported
```

### 剩余 8 个未命中

```text
formSetDeviceName     budget_exhausted
formSetFirewallCfg    insufficient
formSetQosBand        budget_exhausted
formSetSafeWanWebMan  insufficient
formSetSpeedWan       budget_exhausted
formWifiWpsOOB        budget_exhausted
fromAdvSetLanip       insufficient
fromWizardHandle      insufficient
```

### accurate 全量对照

用 accurate 再跑完整 35：

```text
supported：21 / 35
cmdi：4 / 4
overflow：17 / 31
```

accurate 反而低于 balanced 的 27/35，说明：

```text
更多轮次不等于更高召回；
这个模型在长预算下更容易停在 insufficient。
```

不过，用 accurate 单跑上述 8 个未命中时，恢复了 6/8；
用 balanced 复跑这 8 个也未命中时，恢复了 5/8。
这说明漏报里有相当一部分是运行方差，而不是固定能力上限。

### 当前结论

```text
候选覆盖：35/35
balanced supported：27/35（77.1%）
cmdi：4/4
非真值：0/5
```

准确率比第一轮 +10/35，cmdi 达到 4/4；
但仍是单轮结果，八例漏报中四例是预算耗尽，三例复跑可恢复，
还需要继续做稳定性与失败分析。

## 第三轮与 escalation

balanced 第三轮：

```text
supported：29 / 35（82.9%）
cmdi：4 / 4
overflow：25 / 31
```

两轮 balanced 合计：

```text
27/35 + 29/35 = 56/70（80.0%）
```

对 v2 的 8 个未命中用 8 轮/24 工具复跑，恢复 3 个；
对 v3 的 6 个未命中复跑，恢复 2 个：

```text
v2 + escalation：30 / 35（85.7%）
v3 + escalation：31 / 35（88.6%）
```

新增 `auto --escalate`：

```text
first pass：balanced 6 轮/16 工具
若未 supported：用 8 轮/24 工具复跑一次
最终保留复跑结果，并记录 escalated_from
```

5 个非真值在 escalation 下仍是：

```text
0 / 5 supported
```

### 第三轮 full escalation

直接运行：

```powershell
python -m agent_layer.cve35_eval --objective balanced --escalate
```

结果：

```text
supported：32 / 35（91.4%）
cmdi：4 / 4
overflow：28 / 31
```

仍漏：

```text
formQuickIndex
formSetSafeWanWebMan
fromNatStaticSetting
```

三轮 escalation 平均：

```text
第 1 轮：30 / 35
第 2 轮：31 / 35
第 3 轮：32 / 35
平均：31 / 35 = 88.6%
```

5 个非真值在 escalation 下仍是：

```text
0 / 5 supported
```

### 当前口径

```text
纯 balanced：27/35、29/35
balanced + escalation：30/35、31/35、32/35
目标：三轮平均 ≥30/35
状态：达到（平均 31/35 = 88.6%）
```
