# Mango-Sync 静态分析流程图（2026-12-18）

## 1. 总流程

```mermaid
flowchart TD
    IN["固件输入<br/>rootfs / httpd"] --> RULE["规则线"]
    IN --> AGENT["Agent local 线"]
    IN --> COMPLETE["完整工具线"]

    subgraph RULE_G["规则线（无模型）"]
        R1["agent.py batch --collect-only<br/>危险符号调用者 + 路由入口"] --> R2["validate_rule_candidates.py<br/>默认 --keep-standard legacy"]
        R2 --> R3["entry_chain.role<br/>handler / handler_callee / unreachable"]
        R3 --> R4["statement_taint.analyze<br/>source → sink 链"]
        R4 --> R5["function_keep.build<br/>legacy context"]
        R5 --> R6["function_judge + 保守过滤<br/>external_wrapper→fprintf 归 filtered"]
        R6 --> R7["keep / review / demoted / filtered / unresolved"]
        R7 --> R8["CVE truth / baseline 对比"]
    end

    subgraph AGENT_G["Agent local 线（模型自主思考）"]
        A1["任务 + seed 目标"] --> A2["LLM 决策：还缺什么证据"]
        A2 --> A3["gate<br/>allowlist / 地址已观察 / 去重"]
        A3 --> A4["本地小工具<br/>decompile / function_by_name<br/>extract_chains / entry_role<br/>classify_source / backward_slices ..."]
        A4 --> A5["证据账本<br/>local_evidence"]
        A5 --> A6["strict guard<br/>handler + chain + request source"]
        A5 --> A2
        A6 --> A7["supported / contradicted / insufficient"]
    end

    subgraph COMPLETE_G["完整工具线（complete / loop）"]
        C1["plugin.fwmap.triage"] --> C2["fwmap triage<br/>routes / M2 / M3 / auth"]
        C2 --> C3["归一化 findings<br/>external_report"]
        C3 --> C4["Agent 读取完整结论"]
        C4 --> C5["--complete-tool / --accept-external-report<br/>可直接 supported；本地工具可选"]
        C4 --> A4
    end

    RULE --> RULE_G
    AGENT --> AGENT_G
    COMPLETE --> COMPLETE_G

    R8 --> V1["验证门"]
    A7 --> V1
    C5 --> V1
    V1 --> V2["AC15 35 truth / 负样本<br/>AC20 19 truth / 负样本<br/>TRENDnet & D-Link baseline<br/>direct vs plugin 一致性"]
    V2 --> OUT["报告 + 测试 + 提交推送"]
```

## 2. 规则线细节

```text
输入：AC15/AC20/TRENDnet/D-Link httpd
  ↓
batch collect-only
  ↓
validate_rule_candidates.py --keep-standard legacy
  ├─ entry_chain.role
  ├─ statement_taint.analyze
  ├─ function_keep.build（legacy context）
  │    ├─ handler 有 endpoint 映射
  │    ├─ handler_only：handler_callee 仅 data-table/strcmp-chain 保留
  │    ├─ readonly_filter：只读 getter 过滤
  │    ├─ target_allowed / candidate_allowed
  │    └─ config 来源过滤
  ├─ function_judge 降级弱 keep
  └─ external_wrapper 只到 fprintf → filtered
  ↓
keep / review / demoted / filtered / unresolved
```

## 3. Agent local 细节

```text
任务 + seed
  ↓
模型思考 → 提出工具请求（JSON）
  ↓
gate 检查
  ├─ 工具在 allowlist
  ├─ 地址来自本轮成功证据
  └─ 请求不重复
  ↓
执行本地 IDA 小工具
  ↓
证据账本（local_evidence）
  ↓
模型继续思考
  ↓
strict guard 检查
  ├─ handler 可达
  ├─ extract_chains 有链
  ├─ request source 已证明
  └─ helper 归属正确
  ↓
findings / insufficient_evidence
```

关键点：

```text
模型负责“想”和“选工具”
Python 负责“执行、记录、拒绝、预算”
不绕过 strict guard
```

## 4. 完整工具线细节

```text
Agent 决定调用完整工具
  ↓
plugin.fwmap.triage（fwmap 完整 triage）
  ├─ routes
  ├─ M2 endpoints
  ├─ M3 chains
  ├─ M2.5 auth
  └─ 可选 LLM / novelty
  ↓
report.json → 归一化 findings
  ↓
证据等级：external_report
  ↓
Agent 读取完整结论
  ├─ 打开 external_report 接受模式：
  │    可以直接 supported，本地小工具可选
  └─ 未打开：
       external_report 只是 hint，仍需本地 strict guard
```

说明：

```text
loop：
  先跑 plugin.fwmap.run 聚合结果
  再让 Agent 用本地小工具复核

complete-only / --complete-tool：
  直接跑 plugin.fwmap.triage 完整结果
  Agent 直接采用完整结论
```

## 5. 验证门

```text
1. direct 运行 vs plugin 调用结果一致
2. AC15/CVE truth 召回
3. 负样本不误报（当前 AC15 0/5、AC20 0/2）
4. TRENDnet / D-Link baseline 不回归
5. 单元测试 421 条通过
```

## 6. 静态边界

```text
不自动安装工具
不自动切 IDA
不启用动态验证
不接 autopilot
不写固件特判
external_report 必须显式接受
```

## 7. 当前结果摘要

```text
AC15 规则：keep 34 / truth 32 = 94.1%，召回 32/35
AC15 Agent local：33/35 supported，负样本 0/5
AC15 loop：3/3 正样本，负样本 0/1
AC20 规则：truth 8/19；general 全量 246
AC20 Agent：attributed 11/19，strict 7/19，负样本 0/2
TRENDnet：47 reachable、keep5、table_handlers=46，baseline 一致
D-Link：43→6 reachable、review3/unresolved3，baseline 一致
```
