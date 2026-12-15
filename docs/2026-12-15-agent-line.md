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
1. 插件扩展后做一次 AC15 小回归（需 IDA 切回 AC15）
2. 插件扩展后做一次 AC20 小回归（需 IDA 切回 AC20）
3. 如有余力，用 Edimax BR-6478AC 做有真值的非腾达验证
4. 文档与提交收尾
```

## 规则后续

规则线冻结期间不处理以下问题：

```text
规则为什么不能通用
source/sink/auth 常量抽取
规则 profile 化
```

Agent 收口完成后再单独讨论。
