# 工具适配协议 v2（2026-12-16）

## 目标

把外部工具适配拆成两种清晰模式，同时统一证据等级、环境状态和人工确认边界：

```text
detail：小工具，返回结构化明细，Agent 组合使用
complete：完整工具，一次运行返回可吸收的完整结果
```

任何工具结果仍然只是 `tool_reported` 线索，最终 `supported` 仍由本地证据和 strict guard 决定。

## 1. 公共结果外壳

外部分析工具统一返回：

```json
{
  "ok": true,
  "tool": "m2",
  "provenance": "fwmap",
  "hint_only": true,
  "evidence_class": "tool_reported",
  "content_mode": "detail",
  "environment": {"static": "passed", "dynamic": "not_available"},
  "artifacts": {},
  "limits": [],
  "result": {},
  "summary": "可选"
}
```

说明：

```text
result：按工具定制；detail 是结构化明细，complete 是工具完整结果
summary：可选；complete 模式可以不提供
content_mode：detail / complete
evidence_class：tool_reported / external_report / local_evidence
environment：static / dynamic 明确状态
limits：截断、未运行项、人工确认项
artifacts：报告/原始输出路径
```

## 2. detail 模式

小工具返回明细，Agent 可以自己组合。

### fwmap m2

以前：

```text
endpoints = 33
```

现在：

```json
{
  "strategy": "strcmp-chain",
  "total_endpoints": 33,
  "shown": 25,
  "endpoints": [
    {
      "uri": "/cgi-bin/DownloadCfg",
      "handler": "",
      "handler_name": "",
      "address": "0x42e10c",
      "function": "fileInWebroot",
      "refs": [{"at": "0x42e10c", "function": "fileInWebroot"}],
      "strategy": "strcmp-chain",
      "confidence": "low"
    }
  ],
  "address_space": "ghidra",
  "address_note": "normalized to 0x; verify against IDA base/function start before local lookup"
}
```

限制：

```text
endpoints 限制 25 条
refs 每条最多 5 个
```

### fwmap m3

现在返回候选明细：

```json
{
  "total_candidates": 80,
  "shown": 20,
  "candidates": [
    {
      "function": "FUN_0040c9e0",
      "address": "0x40c9e0",
      "source_count": 10,
      "sink_count": 9,
      "sources": [
        {"api": "websDecodeUrl", "param": "", "at": "0x40cd50", "weak": false}
      ],
      "sinks": [
        {"api": "strncpy", "category": "bof", "at": "0x40ca3c"}
      ]
    }
  ],
  "address_space": "ghidra",
  "address_note": "..."
}
```

限制：

```text
candidates 限制 20 条
sources / sinks 各最多 5 个
```

### fwmap auth

返回每个端点的 auth 状态和原因：

```json
{
  "total_endpoints": 33,
  "shown": 25,
  "endpoints": [
    {
      "uri": "/addressNatList.asp",
      "address": "0x484d7c",
      "function": "FUN_00484be0",
      "auth": {"status": "unknown", "reason": "handler 未定位或反编译失败"}
    }
  ]
}
```

### binwalk

detail 模式的两个工具：

```text
list_signatures：文本结果
scan：-q -l - 的 JSON 结果
```

## 3. 地址规范化与 IDA 对齐

### 规范化

fwmap/Ghidra 的地址统一转成 `0x...`：

```text
00484d7c -> 0x484d7c
0040c9e0 -> 0x40c9e0
```

保留 `address_space = ghidra` 和 `address_note`，不假装等同于 IDA 地址。

### 对齐检查

新增：

```text
agent_layer/fwmap_alignment.py
tools/check_fwmap_alignment.py
```

检查方式：

```text
fwmap m2 的 callsite 地址
→ IDA function_at 解析包含该地址的函数
→ 比较函数名（支持 FUN_00484be0 vs sub_484BE0 这类前缀差异）
```

真实检查（当前 IDA 为 TRENDnet TEW-818DRU）：

```text
binary：usr/sbin/httpd（同一 sha）
m2 shown：25
match：15
mismatch：0
unresolved：10
  → 这 10 个 endpoint 的 refs 是 "data"/low，不是代码地址
alignment：partial
```

结论：

```text
可解析的 15 个端点全部匹配，没有发现地址偏移错误；
剩余 10 个是 fwmap 本身未定位 handler 的低置信度端点。
AC20 对齐尚未重跑（当前 IDA 未加载 AC20）。
```

报告：

```text
runs/fwmap-ida-alignment-report.json
```

### AC15 复验（2026-12-16）

IDA 切到 AC15 后重新运行：

```text
binary：D:\chatgpt\ac15-reference\squashfs-root\bin\httpd
m2 shown：25（总端点 184）
match：25
mismatch：0
unresolved：0
alignment：aligned
```

第一次 AC15 检查里有 11 个 `address="table"` 的端点被记为 unresolved；
它们的 `handler_name` 是已知的。新增了按 handler name 回退到
`function_by_name` 的检查后，这 11 个也全部与 IDA 对齐：

```text
resolved_by = address 或 handler_name
```

报告：

```text
runs/ac15-fwmap-alignment-report.json
```

### AC20 复验（2026-12-16）

IDA 切到 AC20 后运行：

```text
binary：D:\chatgpt\ac20-reference\squashfs-root\bin\httpd
m2 shown：25（总端点 33）
match：25
mismatch：0
unresolved：0
alignment：aligned
```

说明 AC15（ARM）和 AC20（MIPS）的 fwmap 地址都能和 IDA 函数对齐。

报告：

```text
runs/ac20-fwmap-alignment-report.json
```

## 4. complete 模式

adapter spec 增加：

```json
{
  "mode": "complete",
  "tools": [{"name": "run", ...}],
  "summary_field": "summary",
  "environment": {"static": "passed", "dynamic": "not_run"},
  "artifacts": {"report": "report.json"},
  "limits": ["dynamic 未运行"]
}
```

约束：

```text
complete 模式必须只有一个 run 工具
summary 可选：
  - 可用 summary_field 从结果提取
  - 或使用静态 summary 文本
  - 或完全不提供
result 保存工具完整结果
status = completed
environment / artifacts / limits 透传
```

生成插件返回：

```json
{
  "ok": true,
  "tool": "run",
  "status": "completed",
  "result": {"...": "工具完整结果"},
  "summary": "可选",
  "environment": {"static": "passed", "dynamic": "not_run"},
  "artifacts": {"report": "report.json"},
  "limits": ["dynamic 未运行"],
  "content_mode": "complete",
  "evidence_class": "tool_reported",
  "hint_only": true,
  "provenance": "tool"
}
```

说明：

```text
Agent 不需要知道工具内部步骤
可以读取 result / summary / artifacts
据此决定下一步本地复核
```

## 5. 环境状态与 preflight

### adapter spec

```json
"environment": {"static": "passed", "dynamic": "not_run"}
```

生成插件会把环境状态带入结果。

### onboarding recipe

```json
{
  "environment": {"static": "passed", "dynamic": "not_run"},
  "preflight": [
    "\"C:\\Python311\\python.exe\" --version"
  ]
}
```

preflight 在 clone 之前执行；失败则直接停止：

```text
preflight_failed
```

动态工具仍要求：

```text
--approve-dynamic
VM/容器隔离
```

## 6. 证据等级分离

证据账本现在记录：

```text
local_evidence   本地 IDA/链/入口证据
tool_reported    外部工具报告
external_report  外部完整工具报告（预留）
```

已实现：

```text
agent.record 为每条成功证据写 evidence_class
外部插件结果默认 tool_reported
本地工具结果默认 local_evidence
validate_finish 要求实质性结论至少引用一条非 hint 本地证据
strict guard 仍要求 handler / 请求源 / extract_chains
```

不会发生：

```text
fwmap m2/m3 或完整工具说 supported
→ 系统直接 supported
```

### fwmap complete 真实实现与对比（AC15）

在 `plugins/fwmap` 新增 `plugin.fwmap.run`：

```text
输入：binary（必填）+ rootfs（可选）
内部：routes（有 rootfs 时）+ m2 + m3 + auth
输出：content_mode=complete、status、counts、result、summary、
      environment={static, dynamic=not_run}、limits、errors
不接 autopilot；不运行动态验证
```

AC15 真实结果：

```text
routes=113
endpoints=184
candidates=8
auth_total=184
status=completed
environment={static: passed, dynamic: not_run}
```

Agent 对比：

```text
detail：
  run explore-20261216-152814-8b8490
  5 rounds / 16 tools / completed / insufficient_evidence
  调 fwmap.m2 + candidate_queue + extract_chains + entry_role + decompile
  elapsed=69.68s
  evidence: local_evidence=15, tool_reported=1
  findings=3（均 insufficient_evidence）

complete：
  run explore-20261216-154014-6de137
  2 rounds / 3 tools / completed / insufficient_evidence
  调 functions / string_page / plugin.fwmap.run
  Agent 吸收完整结果后直接总结并给下一步，没有调用本地链/入口工具
  elapsed=263.89s
  evidence: local_evidence=2, tool_reported=1
  findings=0（只读工具结果，未做漏洞结论）
```

结论：

```text
complete 调用次数/轮次明显减少（16→3，5→2）；
但 complete 需要一次聚合 m2/m3/auth，实际墙钟时间更长（69.68s→263.89s）；
detail 保留更多本地证据链；
两者都未产生 supported（本轮 cmdi discovery）；
complete 结果仍是 tool_reported，strict supported 仍需本地证据。
```

AC20 上直接调用 `plugin.fwmap.run`：

```text
routes=121
endpoints=33
candidates=80
auth_total=33
status=completed
environment={static: passed, dynamic: not_run}
```

说明 complete 模式在 AC15/AC20 都能跑；AC20 的 IDA 地址对齐仍待切换后复验。

### 对比结果可复现

新增：

```text
agent_layer/run_compare.py
tools/compare_agent_runs.py
```

用法：

```powershell
python -X utf8 tools\compare_agent_runs.py `
  --run detail=runs\explore-20261216-152814-8b8490 `
  --run complete=runs\explore-20261216-154014-6de137 `
  --report runs\detail-complete-comparison.json
```

输出包含：

```text
rounds / tool_calls / elapsed_seconds
evidence_classes
tool_counts / plugin_tools
findings / finding_statuses
delta_vs_first
```

真实对比：

```text
detail → complete：
  rounds: -3
  tool_calls: -13
  elapsed_seconds: +194.21
```

即调用更少，但墙钟时间更长。

## 7. 测试

```text
新增：
  test_fwmap_detail.py：4
  test_fwmap_alignment.py：5
  test_evidence_classes.py：3
  test_plugin_scaffold.py：+3 complete 模式
  test_tool_onboarding.py：+3 preflight/complete
  test_fwmap_complete.py：4
  test_run_compare.py：2

全量：415 条通过
```

## 8. 当前边界

```text
fwmap m2/m3/auth：detail 已实现并真实验证
fwmap complete 静态流程：已实现并真实验证（dynamic=not_run）
binwalk：已重新生成 v2 envelope
toolsearch：不属于分析证据，保持 discovery 语义
其他索引工具：仍未真实验证
地址对齐：AC15 aligned 25/25；AC20 aligned 25/25；TRENDnet partial（data/low 端点未解析）
```

## 9. 下一步

```text
1. 切 IDA 到 AC20，复跑 fwmap ↔ IDA 对齐
2. 评估 detail vs complete 对 Agent 调用次数/结论质量的影响
3. 接 unblob/radare2 等 detail 工具时复用同一 recipe
4. 决定完整工具的 external_report 采信策略
```
