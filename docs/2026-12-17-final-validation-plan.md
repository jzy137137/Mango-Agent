# 静态收尾验证计划（2026-12-17）

## 1. 当前状态

```text
AC15：规则 35 真值 32/35；Agent local 8/8、35 真值 32/35、负样本 0/5；loop 2/3
TRENDnet：规则 47 可达 47/47 与修复前一致；Agent 只做过滤链 smoke
D-Link：fwmap 完整工具 completed；规则/Agent 未跑
AC20：地址对齐 25/25；规则/Agent 未用新版本复测
```

## 2. 待完成

### 2.1 AC20 规则 + Agent（需要 IDA 加载 AC20）

已准备：

```text
bench/entries-ac20-truth19.json   19 条真值入口
bench/ac20-truth19.json           summary 映射
bench/agent-eval-ac20.json        19 正 + 2 带标签负 + 8 non_truth
```

运行：

```powershell
python -X utf8 bench\study_benchmark.py `
  --binary D:\chatgpt\ac20-reference\squashfs-root\bin\httpd `
  --entries bench\entries-ac20-truth19.json `
  --max-tools 24 --max-questions 8 --depth 2 `
  --out runs\study-bench\ac20-truth19-regression

python -X utf8 tools\summarize_truth_benchmark.py `
  --out runs\study-bench\ac20-truth19-regression `
  --truth bench\ac20-truth19.json

python -X utf8 tools\run_agent_eval.py `
  --manifest bench\agent-eval-ac20.json `
  --arms local,loop `
  --out runs\agent-eval-ac20 `
  --max-rounds 10 --max-tools 24
```

说明：

```text
AC20 只有 2 个带标签负样本（formGetWanParameter、formStartWifiWps）；
另有 8 个 non_truth（未证明安全，不按误报计数，只观察是否被 supported）。
```

### 2.2 D-Link 规则 + Agent（需要 IDA 加载 D-Link）

已准备：

```text
bench/dlink-eval.json    target FUN_00408850 (/index.cgi, Ghidra 0x408850)
```

计划：

```text
1. agent.py batch <D-Link httpd> --focus general --collect-only
2. tools/validate_rule_candidates.py
3. Agent local/loop smoke（先核对 IDA 中 FUN_00408850 地址）
```

D-Link 没有 CVE 真值标签，只能做可运行性/通用性 smoke，不能算召回率。

### 2.3 AC15 稳定性 spot-check

选 2–3 个 AC15 真值函数重复跑 local，观察：

```text
是否稳定 supported
是否出现以前 supported / 现在 budget_exhausted 的波动
```

### 2.4 最终验收表

更新：

```text
docs/2026-12-16-validation-acceptance.md
docs/2026-12-16-static-closure.md
docs/2026-12-16-agent-recall-fix.md
```

## 3. 当前阻塞

IDA MCP 当前不可用：

```text
ida_url = http://127.0.0.1:13337/mcp
agent.py doctor：无法连接接口
IDA 进程存在，但没有加载 binary / MCP 服务未监听
```

需要用户：

```text
1. 用 IDA 打开 D:\chatgpt\ac20-reference\squashfs-root\bin\httpd
2. 启动 IDA MCP 服务（13337）
3. 确认 python -X utf8 agent.py doctor 能连上
```

之后先跑 AC20；再切 D-Link。
