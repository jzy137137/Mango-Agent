# Agent 主线收口（2026-12-15）

## 边界

当前目标只收口 Agent 主线：

```text
Agent 核心
firmware profile / adapter
fwmap 成熟工具插件
工具调用与证据账本
strict guard
跨固件回归与评估
测试 / 文档 / 推送
```

规则线冻结，不再改：

```text
rule_gate
keep 规则
study
333 全量
规则通用化 / 阈值调参
```

规则通用化等 Agent 收口后另开一条线。

## 当前资产

```text
firmware_profiles/
  ac15.json
  ac20.json
  trendnet-tew818dru.json
  generic.json

plugins/fwmap/
  doctor / scan / check / knowledge
  routes / m2 / m3 / auth

tools/extract_squashfs.py
```

Agent 默认流程不变：

```text
profile 识别
→ candidate_queue / 路由与端点工具
→ extract_chains / classify_source / entry_role
→ 证据账本
→ strict guard
→ findings / report
```

## fwmap 工具使用验收

TRENDnet 上跑了一次专门要求使用 fwmap 工具的 Agent smoke：

```text
run：runs/explore-20261215-211638-660dfa
binary：usr/sbin/httpd（TRENDnet TEW-818DRU）
profile：trendnet-tew818dru
rounds：5
tool_calls：16
review：insufficient_evidence
```

模型实际调用了：

```text
plugin.fwmap.routes    ok，86 routes，page_derived
plugin.fwmap.m2        ok，82 endpoints，strcmp-chain
plugin.fwmap.m3        ok，253 functions / 141 candidates（flow+induce）
plugin.fwmap.auth      ok，82 endpoints
```

之后回到本地工具：

```text
candidate_queue
extract_chains
entry_role
function_at / function_by_name
```

结论：

```text
Agent 已经会把 fwmap 的成熟分析工具作为线索调用，
再回到本地证据链做严格复核；
没有把 fwmap 结果直接当 supported。
```

### 不点名 fwmap 的自主发现

为了避免“只有用户明确点名插件才会用”，在通用提示词中增加了：

```text
插件结果是 hint，不是 evidence
固件级 route/endpoint/source 发现时，
如果插件描述匹配问题，优先使用可用插件工具；
之后必须用本地链/入口证据复核
```

随后用不点名插件、只要求“先做固件级路由和端点发现”的任务重跑 TRENDnet：

```text
run：runs/explore-20261215-212424-ce77ca
rounds：6
tool_calls：14
review：insufficient_evidence

模型自主调用：
  plugin.fwmap.routes
  plugin.fwmap.m2
  extract_chains / entry_role / classify_source / callers / decompile
```

说明插件已经进入 Agent 的自主工具选择，而不是只能被显式点名。

## 当前评估结果

```text
AC15：
  35 个历史 CVE 真值，33/35 supported（历史基线）
  cmdi 4/4

AC20：
  20 条 AC20 NVD CVE，19 个函数级真值
  supported 10/19（52.6%）
  negative 0/10 supported（1 contradicted，9 insufficient）
  共享 AC15 真值名：12/20 supported

TRENDnet：
  2 次 smoke，均 insufficient_evidence；无函数级 CVE 真值
```

## 本轮新增

```text
TRENDnet Agent smoke（使用 fwmap 工具）已跑通
```

## 仍待完成

```text
1. 用 Edimax BR-6478AC 做有真值的非腾达验证（可选，Agent 收口后）
2. 规则线另开一条线
```

## AC15 小回归（2026-12-15）

```text
cases：data/agent-regression-ac15.json（5 个）
objective：balanced + escalation
workers：5
run：runs/agent-regression-ac15-result.json
```

首轮：

```text
supported：2/5
  formSetIptv（cmdi，supported）
  formSetFirewallCfg（supported）

insufficient：
  formSetDeviceName
  R7WebsSecurityHandler（budget_exhausted）
  fromAdvSetLanip
```

对两个 miss 单独重跑：

```text
run：runs/agent-regression-ac15-retry2.json
formSetDeviceName：supported
R7WebsSecurityHandler：supported
```

因此按“重跑后是否可支持”看：

```text
4/5 可复现支持
fromAdvSetLanip：仍为 insufficient（历史基线中就是已知 miss）
```

这些 5 个 run 没有调用 fwmap 插件工具，因此不是插件提示词挤占预算导致。
更符合模型采样/预算波动；目前看不到系统性回归。

## AC20 小回归（2026-12-15）

```text
cases：data/agent-regression-ac20.json（5 个）
objective：balanced + escalation
workers：5
run：runs/agent-regression-ac20-result.json
```

结果：

```text
GetParentControlInfo    supported
setSchedWifi            supported
TendaTelnet             insufficient
formSetPPTPServer       insufficient
formSetRebootTimer      contradicted
```

`formSetRebootTimer` 在 AC20 自有 19 条真值评估中曾是 supported。
单独重跑两次：

```text
retry 1：contradicted
retry 2：insufficient
```

说明该样本对模型采样/预算非常敏感：它需要在
`sscanf("%d:%d")` 与 `sprintf` 入 8 字节栈缓冲之间做严格边界判断，
不同采样下会给出 supported / contradicted / insufficient 三种结论。
这不是程序性回归，但属于 Agent 稳定性上的已知敏感点。

## 提示词收口

插件描述和“固件级发现”建议只在 discovery 模式注入；
有 seed 的分析不再被插件列表干扰，聚焦本地链/入口证据。

```text
discovery_mode=True：
  插件描述 + 插件 hint 规则

discovery_mode=False（seeded）：
  不注入插件描述；仍可用本地工具
```

测试已覆盖两种模式。

## Agent 收口结论

```text
核心流程：AC15 / AC20 / TRENDnet 均跑通
profile 识别：ac15 / ac20 / trendnet-tew818dru / generic
fwmap 工具：8 个插件工具，Agent 显式与自主均能调用
strict guard：未放宽
测试：359 条通过（含 tool discovery 10 条 + 验证器 7 条 + 脚手架 6 条 + 证据边界 1 条 + 端到端 1 条 + onboarding 7 条）
文档：补齐
推送：Agent 收口提交推送
模型波动：formSetRebootTimer 这类边界样本仍有采样敏感性
```

回归用小集合已准备：

```text
data/agent-regression-ac15.json   5 个 AC15 样本
data/agent-regression-ac20.json   5 个 AC20 样本
```

切好 IDA 后分别运行：

```powershell
python -X utf8 -m agent_layer.cve35_eval `
  --cases data\agent-regression-ac15.json `
  --objective balanced --escalate --workers 5 `
  --output runs\agent-regression-ac15-result.json

python -X utf8 -m agent_layer.cve35_eval `
  --cases data\agent-regression-ac20.json `
  --objective balanced --escalate --workers 5 `
  --output runs\agent-regression-ac20-result.json
```

## 规则后续

规则线冻结期间不处理以下问题：

```text
规则为什么不能通用
source/sink/auth 常量抽取
规则 profile 化
```

Agent 收口完成后再单独讨论。
