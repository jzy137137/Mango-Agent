# Agent vs Rule-only vs Pure-model（2026-12-14）

## 三种流程

```text
Rule-only：
  固定 study 流程，无模型，调用规则/IDA 工具

Agent：
  在线 DeepSeek，主动选择工具，带 gate/证据账本

Pure-model：
  只给模型 seed 函数的反编译代码，不给工具协议，
  模型只能根据当前代码一次性判断
```

## 结果

### 4 个 cmdi 真值

```text
Rule-only：4/4 keep，每例 64 次工具，约 190 秒
Agent balanced：五轮 17/20，最近两轮 4/4，每例约 10–13 秒
Pure-model：3/4 supported，每例约 1.8 秒
```

### 5 个非真值

```text
Rule-only：未完成同批（study 很慢）
Agent balanced：0/5 supported
Pure-model：1/5 supported（formGetWanParameter 误报）
```

## 关键结论

### 1. Pure-model 更快，但更容易误报

这是必须诚实记录的：

```text
Pure-model 一次调用约 1.8 秒，比 Agent 的 10–13 秒快；
但它在 5 个非真值中把 formGetWanParameter 报成了 supported。
```

所以不能宣称：

```text
Agent 比纯模型推理在所有场景都更快
```

### 2. Agent 比 Rule-only 快很多，但代价是多轮模型调用

```text
Rule-only 单例约 190 秒、64 次工具调用
Agent 单例约 10–13 秒、10 次左右工具调用
```

这个对比能支持“Agent 自动调度工具比人工/Rule-only 逐函数流程更快”。

### 3. Agent 的优势是“更可复核”，不是绝对最快

Agent 的每个 finding 都能追溯到：

```text
E000n 成功工具证据
source classification
chain
entry_role
```

Pure-model 的证据只是“模型引用的代码片段”，没有工具账本；
在这个小样本里它还多了一个非真值误报。

## 如何理解“调用工具更快”

应该区分：

```text
比人工逐步操作 / Rule-only 逐函数流程：Agent 更快
比一次性纯模型判断：Agent 不更快
比误报控制/可复核性：Agent 更好
```

老师说的“调用已有工具会更快”，如果指“人工/Rule-only 自动调度”，
现在的数据是支持的；如果指“比一个只看代码的纯模型更快”，
至少当前实现不是。

## 第二次 pure-model 运行

加入 setup 计时后再跑一次（仍是一次模型调用）：

```text
cmdi：3 / 4 supported（1 个 contradicted）
非真值：0 / 5 supported
模型调用平均：1.5s
IDA 取代码 setup：< 0.1s
```

和第一次相比：

```text
第一次：cmdi 3/4，非真值 1/5（formGetWanParameter）
第二次：cmdi 3/4，非真值 0/5
```

纯模型本身也有方差，但从墙钟时间看，它始终明显快于多轮 Agent。
所以“Agent 比纯模型一次调用更快”这个目标，按当前实验数据是不能成立的。

## 下一步

1. 让 Pure-model 也拿到同样完整的工具证据，比较才公平；
2. 或把“更快”定义为 human interventions/time-to-first-evidence；
3. Agent 增加自动化停止策略，减少轮次；
4. 继续重复实验，确认误报与召回稳定性。
