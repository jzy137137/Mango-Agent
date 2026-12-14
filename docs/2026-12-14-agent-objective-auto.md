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

还没有的：

```text
1. 真正的成本模型：模型不知道每个工具的耗时/召回率
2. 全局最优路径搜索：现在只是 bounded policy，不是数学最优
3. review/batch 的 objective
4. Mango 的 focused/concise 模式
5. 完整 4 个 cmdi 真值 + 5 个非真值的重复对照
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

下一步可以把样本扩到 4 个 cmdi 真值 + 5 个非真值，并重复 2–3 次，
再决定默认档位。
