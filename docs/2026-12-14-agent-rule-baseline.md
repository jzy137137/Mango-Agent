# Agent vs Rule-only Study baseline（2026-12-14）

## 目的

在同一批 4 个 cmdi 真值上，对比：

```text
Agent：balanced + 自动工具循环
Rule-only：agent.py study，无模型
```

这是“模型主动调用工具”与纯规则流程的第一次同批对照。

## Rule-only 结果

对 4 个 cmdi 真值跑 `agent.py study`：

| 函数 | 规则结论 | review_status | tool_calls | 耗时 |
|---|---|---|---:|---:|
| `formWriteFacMac` | keep | insufficient_evidence | 64 | 192.3s |
| `formSetSambaConf` | keep | insufficient_evidence | 64 | 185.9s |
| `formsetUsbUnload` | keep | insufficient_evidence | 64 | 184.9s |
| `formSetIptv` | keep | insufficient_evidence | 64 | 约 190s |

特点：

```text
4 个 cmdi 真值都 keep
每个 64 次工具查询
0 次模型请求
没有模型 facts，review_status 都是 insufficient_evidence
```

## Agent 结果

同一批函数，balanced 的最近结果：

```text
4 / 4 supported
平均约 10–13 个工具调用
平均约 10–13 秒
人工介入 0
```

更早的重复轮次有波动：

```text
balanced 五轮：17 / 20
```

## 对比

| 维度 | Rule-only Study | Agent |
|---|---|---|
| 结论 | 4/4 keep | 4/4 supported |
| 单例工具调用 | 64 | 约 10–13 |
| 单例耗时 | 约 190s | 约 10–13s |
| 模型请求 | 0 | 多轮 |
| 人工介入 | 脚本执行 | API 模式 0 |
| 可解释性 | 规则链/keep 表 | 链 + 来源 + 可达性 + findings |

在这个小样本上：

```text
Agent 不是比规则更“省事”的替代品，
而是用更少的工具调用、更少的时间，把 4 个 cmdi 真值都转成了
带来源/链/可达性证据的 supported 假设；
同时它仍然依赖规则底层的链提取能力。
```

## 注意

1. `keep` 是规则链保留，不等于漏洞确认；
2. `supported` 是 agent 的静态风险假设，也不等于可利用；
3. 这个对比只覆盖 4 个 cmdi 真值，没有覆盖 5 个非真值的 rule-only；
4. 还没有纯模型（无工具）基线；
5. study 单例 64 次查询、约 3 分钟，说明规则流程在单个函数上也很重。

## 结论

这次对照支持了老师的核心方向：

```text
让模型主动调用已有工具，
可以比人工/Rule-only 的逐函数流程更快地完成候选取证和解释。
```

但它不是“替代规则”：agent 仍调用 rules 的链/来源/入口能力，
也不决定最终 keep。
