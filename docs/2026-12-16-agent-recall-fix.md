# Agent 高召回修复（2026-12-16）

## 1. 问题

扩样本初始评测（8 正 + 5 负）：

```text
local：真值 supported 3/8，负样本 0/5
loop：complete → 本地复核，0/4
```

而规则线 AC15 35 真值是 32/35 keep。Agent 召回明显低于规则线，不能验收。

## 2. 失败原因（从失败 run 诊断）

```text
1. helper sink 没有继续追：
   formSetDeviceName 的 sink 在 sub_C6D58 内
   addWifiMacFilter 的 sink 涉及 sub_95448
   Agent 停在了 helper 层，strict guard 要求归属到 handler

2. 把“格式校验”当成长度边界：
   sscanf/strncmp MAC 校验并不限制输入长度
   Agent 把它当作 mitigations，导致 insufficient

3. 预算不够：
   formSetFirewallCfg 6 轮 budget_exhausted
   fromAdvSetLanip / R7 需要 7–9 轮
   默认 6 轮/16 工具偏紧

4. loop 设计缺陷：
   没有 seed 时，目标函数不在 functions/string_page 第一页
   extract_chains 对未观测地址被拒
   complete 结果截断且本身耗时约 280 秒
```

其中 formSetFirewallCfg 在早期 run 里曾经 supported，后来因轮次预算耗尽变成 budget_exhausted，说明预算和工具选择是实际瓶颈。

## 3. 修改

### 3.1 Agent 提示（通用，无固件特判）

```text
helper/wrapper 必须 function_by_name + decompile 核实并归属到 handler
格式校验不是长度边界
不要仅因长度上界或 auth 状态未证明就把通过 strict guard 的 handler 链降级
未解析的 chain helper/wrapper 会进入 unresolved 提示
```

### 3.2 预算

评测显式使用：

```text
max_rounds=10
max_tools=24
```

### 3.3 loop 编排

增加通用 prelude：

```text
--prelude-tool plugin.fwmap.run
--prelude-args '{"binary":"...","rootfs":"..."}'
```

在模型循环前执行一次完整工具，写入 `tool_reported` 证据。
配合 `--seed` 让目标函数进入观测，解决 loop 中目标地址未观测的问题。
Runner 的 loop 组现在使用：

```text
seed + complete prelude + 本地工具循环
```

## 4. 修复后结果

### 4.1 扩样本 local（13 次）

```text
正样本 supported：8/8
负样本 supported：0/5
```

明细：

```text
formSetIptv             supported  4 rounds / 8 tools  / 16.03s
formSetFirewallCfg      supported  2 rounds / 6 tools  / 17.31s
fromAdvSetLanip         supported  9 rounds / 18 tools / 32.64s
formSetDeviceName       supported  4 rounds / 8 tools  / 14.32s
R7WebsSecurityHandler   supported  7 rounds / 15 tools / 28.93s
addWifiMacFilter        supported  5 rounds / 11 tools / 17.27s
form_fast_setting_wifi_set supported 3 rounds / 7 tools / 17.92s
setSchedWifi            supported  7 rounds / 14 tools / 23.84s
```

负样本：

```text
formMfgTest             insufficient
formGetWanParameter     insufficient
delay_restart_multiwan  insufficient
formStartWifiWps        insufficient
formSetUsbPrint         contradicted
```

从 3/8 提升到 8/8，负样本仍然 0/5 supported。

### 4.2 扩样本 loop（4 次）

```text
formSetIptv         supported  4 rounds / 7 tools / 292.95s
formSetFirewallCfg  supported  2 rounds / 7 tools / 282.90s
fromAdvSetLanip     insufficient 7 rounds / 7 tools / 299.53s
formMfgTest         insufficient 2 rounds / 6 tools / 285.05s
```

```text
complete 调用：4/4
正样本 supported：2/3
负样本 supported：0/1
```

loop 从 0/4 提升到 2/3 正样本，但仍低于 local；complete 仍耗时约 280 秒。

fromAdvSetLanip 追加复测（max_rounds=12，并在 loop 提示中明确要求 helper 闭合）：

```text
completed / insufficient_evidence
11 rounds / 9 tools / 317.76s
```

仍然没有 supported，说明它的 loop 缺口主要不是轮次，而是：

```text
complete 结果没有目标细节（截断）
Agent 在完整结果后转向本地时，没有达到 local 组的取证深度
```

### 4.3 AC15 35 真值 local（35 次）

```text
supported：32/35（91.4%）
misses：
  formQuickIndex       0x4fef0  insufficient
  formSetPPTPServer    0xb72e4  budget_exhausted
  fromWizardHandle     0x503c4  insufficient
```

与规则线 32/35 keep 一致。  
耗时 9.96–40.4 秒，工具 6–24 次。

## 5. 边界

```text
strict guard：未放宽，负样本 0/5 supported
complete 结果：仍是 tool_reported
高召回模式：local 细粒度工具 + helper 归属
loop 模式：complete prelude + 本地复核，当前 2/3
没有写固件特判
没有调用 Mango / autopilot / 动态验证
```

## 6. 结论

```text
local 召回：通过（扩样本 8/8；35 真值 32/35，与规则线一致）
负样本：0/5 supported，没有观察到误报
loop：部分通过（2/3 正样本；complete 仍慢且结果截断）
      fromAdvSetLanip 在 12 轮复测下仍未通过
```

## 7. 产物

```text
bench/agent-eval-recall-summary.json
bench/agent-eval-recall1-local-results.json
bench/agent-eval-recall2-loop-results.json
bench/agent-eval-truth35-local-results.json
tools/run_agent_eval.py
agent.py（helper 提示 + prelude）
```

注意：D-Link 规则/Agent 验证仍需 IDA 切到 D-Link httpd 后补。
