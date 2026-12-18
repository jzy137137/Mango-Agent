# Agent 最终回归（AC15，2026-12-18）

## 1. 背景

规则线恢复旧口径只改了 `tools/validate_rule_candidates.py`，没有改 Agent 或共享链/入口模块。

按用户要求，在 IDA 切回 AC15 后做最后一次 Agent local 回归。

## 2. AC15 truth35

```text
cases：35
supported：33/35 = 94.3%
misses：
  formQuickIndex    insufficient_evidence
  fromAdvSetLanip   insufficient_evidence
耗时合计：805.2s（约 13.4 分钟）
```

相比之前：

```text
之前：32/35（misses formQuickIndex、formSetPPTPServer、fromWizardHandle）
本次：33/35（misses formQuickIndex、fromAdvSetLanip）
```

## 3. AC15 扩样本（8 正 + 5 负）

```text
正样本：6/8 supported
  misses：fromAdvSetLanip、R7WebsSecurityHandler
负样本：0/5 supported
```

注意：

```text
R7WebsSecurityHandler 在 truth35 本次是 supported
但在扩样本这次是 insufficient
→ 与之前稳定性 spot-check 结论一致：Agent 仍存在轮次波动
```

## 4. AC20 Agent

本次 IDA 是 AC15，未重跑 AC20 Agent。  
之前 AC20 Agent local 结果：

```text
strict：7/19
attributed：11/19
负样本：0/2
loop：1/3
```

Agent 未改动，所以这些结果仍作为参考。

## 5. 结论

```text
AC15 truth35：33/35 supported；负样本 0/5
AC15 扩样本：6/8 正样本；负样本 0/5
波动仍在：R7WebsSecurityHandler、fromAdvSetLanip
Agent 无代码改动
```

产物：

```text
bench/agent-eval-final-ac15-truth35-results.json
bench/agent-eval-final-ac15-expanded-results.json
bench/agent-eval-final-ac15-summary.json
runs/agent-eval-final-ac15-truth35/
runs/agent-eval-final-ac15-expanded/
```

测试：421 条通过。
