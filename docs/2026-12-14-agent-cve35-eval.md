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
