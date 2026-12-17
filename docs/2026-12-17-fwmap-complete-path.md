# fwmap 完整分析主路径（2026-12-17）

## 1. 目标

把 fwmap 从“先拿摘要、再强制本地复核”改成完整工具主路径：

```text
Agent → plugin.fwmap.triage(rootfs)
      → fwmap 自己跑完整 triage
      → 返回最终 report/findings
      → Agent 直接采用 external_report 结论
      → 本地小工具可选，不再强制
```

并且验证：

> 我们这边调用工具得到的结果，与 fwmap 自己独立运行的结果一致。

## 2. 实现

### 2.1 新增 `plugin.fwmap.triage`

`plugins/fwmap/plugin.py` 新增 `triage` 工具，调用：

```text
python -m fwmap triage <rootfs> -o <outdir> --binaries N --no-llm --no-verify
```

默认：

```text
binaries=2（fwmap 默认）
LLM 复核关闭（--no-llm），避免本地模型环境差异
CVE/新颖性核对关闭（--no-verify）
动态验证不运行
```

也支持参数：`binaries`、`limit`、`llm`、`verify`、`top_chains`、`samples`、`force`、`context`。

插件超时上限从 300 秒提升到 3600 秒（full triage 在 AC15 上约 10 分钟）。

### 2.2 结果归一化

fwmap `report.json` 被归一化为：

```text
stats
binaries（path/role/arch/endpoints/chains/kept/demoted/reviewed/...）
findings（fwmap 最终保留的链）
  function / address / source_api / source_param
  sink / sink_category / confidence
  verdict / llm_verdict / conclusion
  llm_reason
conclusions
  kept / confirmed / chains / demoted
agent_rows
artifacts（report.json / report.html / outdir）
limits
```

证据等级：

```text
content_mode = complete
evidence_class = external_report
hint_only = false
```

模型上下文仍压缩为可吸收摘要，但包含：

```text
summary / counts / findings / conclusions / stats
binaries / artifacts / limits
```

完整结果保留在 evidence 账本和 report.json 中。

### 2.3 Agent external_report 模式

新增：

```text
--accept-external-report
```

语义：

```text
当证据是 complete + external_report 时：
  Agent 可以直接引用该证据给出 supported finding
  不要求本地 handler/extract_chains/classify_source 证据
  本地小工具可选
```

同时保留：

```text
没有该标记时：
  external_report 仍是 hint，strict local guard 照旧
local 模式：
  strict guard 不变
```

所以证据层级是分开的：

```text
local evidence      → strict guard
tool_reported/hint  → 只作线索
external_report     → 外部完整结论，需 --accept-external-report
```

### 2.4 评测新增 `complete` arm

`tools/run_agent_eval.py`：

```text
local     = 只用本地小工具
loop      = plugin.fwmap.run 摘要 + 本地小工具
complete  = plugin.fwmap.triage 完整工具，直接采用 external_report
```

## 3. AC15 一致性验证

### 3.1 独立参考：fwmap 自己运行

命令：

```text
python -m fwmap triage D:\chatgpt\ac15-reference\squashfs-root -o runs/fwmap-triage-ac15-ref3 --no-llm --no-verify
```

结果：

```text
elapsed：576.6s
binaries：2（bin/httpd, bin/minidlna）
chains：114
kept：52
confirmed：0
unprotected：143
```

### 3.2 我们这边调用工具

`plugin._triage({'rootfs': AC15 rootfs})`：

```text
elapsed：574.0s
```

结果：

```text
binaries：2
chains：114
kept：52
confirmed：0
unprotected：143
findings：52
```

### 3.3 自动对比

脚本：

```text
tools/compare_fwmap_triage.py
```

命令：

```text
python tools/compare_fwmap_triage.py \
  --reference runs/fwmap-triage-ac15-ref3/report.json \
  --tool bench/fwmap-triage-ac15-plugin.json \
  --out bench/fwmap-triage-ac15-consistency.json
```

结果：

```json
{
  "match": true,
  "diffs": [],
  "reference": {"findings": 52, "chains": 114, "kept": 52},
  "tool": {"findings": 52, "chains": 114, "kept": 52}
}
```

比较字段：

```text
stats（忽略 elapsed）
conclusions（kept/confirmed/chains/demoted）
findings（function/address/sink/verdict/llm_verdict/conclusion）
binaries（path/role/arch/size/endpoints/chains/kept/demoted/reviewed/sink_verified）
```

结论：

> **AC15 上我们调用 `plugin.fwmap.triage` 的结果与 fwmap 自己独立运行的结果完全一致。**

### 3.4 与 AC15 真值的关系

在 52 条 kept 中，例如：

```text
formSetIptv         0xb04d4  kept（2 条链）
fromAdvSetLanip     0x5317c  kept（1 条链）
formSetPPTPServer   0xb72e4  kept（1 条链）
```

而：

```text
formSetFirewallCfg  不在 kept 中（fwmap 判 demoted/其他）
formMfgTest         不在 kept 中（负样本）
```

这说明：

```text
complete 路径直接复用 fwmap 的结论
不是本地 IDA 的 strict 结论
两者召回集合不同是正常的
```

## 4. Agent complete-only 验证

命令：

```text
python tools/run_agent_eval.py \
  --manifest bench/agent-eval-expanded.json \
  --arms complete --cases formSetIptv \
  --out runs/agent-eval-complete-ac15 --timeout 1800
```

结果（`runs/agent-eval-complete-ac15`）：

```text
status：completed
review：supported
rounds：2
tool_calls：3
elapsed_seconds：595.77
complete_called：true
triage_called：true
evidence_classes：external_report 1 + local_evidence 2
target_supported：true
findings：[0xb04d4 supported]
```

Agent 只调用了：

```text
plugin.fwmap.triage（E0003，external_report）
```

辅助本地证据只来自自动初始化的 functions/string_page（E0001/E0002），
没有调用 decompile/extract_chains/entry_role 等本地分析工具。

Agent 结论：

```text
formSetIptv @ 0xb04d4
source_api=FUN_0002ba8c（source_param=list）
sink=FUN_000b00fc / FUN_000b02e8
sink_category=ci；confidence=low
verdict=keep；conclusion=kept
```

与 `plugin.fwmap.triage` findings 一致。

一个叙述差异需要记录：

```text
Agent 在 summary 中写“bin/httpd 共 64 条 kept”
实际 fwmap 报告：bin/httpd kept=43，总 kept=52
```

工具返回值、对比脚本、Agent finding 的地址/verdict 都一致；
这个 64 是模型自行叙述的数字，不在 findings/counts 中。
后续应在 complete 提示中要求“统计数字只能引用 counts/binaries[].kept”，
避免模型自行计算。

## 5. 测试

```text
test_fwmap_triage.py：
  manifest 注册 triage
  triage 归一化保留 fwmap kept/confirmed 结论
  external_report / hint_only=false / content_mode=complete
  findings 地址、LLM 裁决、conclusions

test_plugin_system.py：
  plugin.fwmap.triage 已注册
  长超时 (1800s) 插件允许

test_agent.py：
  complete 证据压缩包含 findings
  external_report 模式可直接 supported
  去掉 --accept-external-report 后仍被 strict guard 拒绝

test_agent_eval_runner.py：
  complete allowlist 只有 plugin.fwmap.triage
  triage 被计为 complete_called
```

全量：410 条通过。

## 6. 限制

```text
1. 本次一致性验证使用 --no-llm --no-verify，保证确定性
2. 动态验证未运行
3. fwmap 完整 triage 在 AC15 上约 10 分钟
4. findings 是 fwmap kept/confirmed 链，不等于本地 IDA strict supported
5. Agent 启动仍需要 IDA 读取 binary 身份/metadata（complete 路径不调用本地分析工具）
6. 完整 chain_list（含 demoted/guard/sink_args）在 report.json，模型上下文只给 kept/confirmed findings
```

## 7. 产物

```text
plugins/fwmap/plugin.py（triage + 归一化）
plugins/fwmap/manifest.json
plugin_system.py（timeout 上限 3600）
agent.py（external_report 模式 + complete 压缩 findings）
tools/compare_fwmap_triage.py
tools/run_agent_eval.py（complete arm）
bench/fwmap-triage-ac15-plugin.json
bench/fwmap-triage-ac15-consistency.json
runs/fwmap-triage-ac15-ref3/report.json
runs/fwmap-triage/squashfs-root-20261217-195551/report.json
docs/2026-12-17-fwmap-complete-path.md
```
