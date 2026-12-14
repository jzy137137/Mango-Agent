# Mango 类 pipeline 工具的在线调用记录（2026-12-14）

## 目的

验证在线 DeepSeek agent 会不会主动调用一个“完整分析流程”工具，而不是只用
`decompile` / `xrefs` 这类原子工具。

这次用 Mango 作为 pipeline 工具：

```powershell
python agent.py explore <httpd> --focus cmdi --mode api --allow-mango `
  --max-rounds 8 --max-tools 24 `
  --task "先用 mango 跑一遍 cmdi，拿到候选后再用 extract_chains/... 复核"
```

运行目录：

```text
runs/explore-20261214-145708-b0e65e
```

## 模型实际行为

模型第一轮就请求了：

```text
mango(category="cmdi", timeout_seconds=1800)
```

说明模型会主动选择 pipeline 工具，不是只会用低层 IDA 工具。

Mango 工具在 `1800s` 后超时；当时的 wrapper 直接抛错，agent 记录：

```text
E0003 mango False
Mango timed out
```

随后模型没有停住，而是自动改用：

```text
strings
candidate_queue
extract_chains
entry_role
decompile
classify_source
```

最后一轮以 `insufficient_evidence` 结束，没有把超时的 Mango 当成成功证据。

## Mango 留下了什么

超时前 Mango 已经写出了：

```text
mango-tool-*/cmdi_results.json
closures: 82
run.log: 约 4 MB
```

但旧 wrapper 在超时时不会读取这个部分结果，所以模型只能看到错误。

## 这轮暴露的问题

1. AC15 的完整 cmdi Mango 分析超过 30 分钟；
2. 旧 wrapper 超时即失败，浪费了已经生成的 82 条候选；
3. 模型选择 `1800s` 是合法的，但整个 agent 会长时间阻塞；
4. 目前没有把 Mango 的部分结果转成模型可用的候选摘要。

## 已做的修复

`external_tool.py` 现在在超时后会：

```text
读取 cmdi_results.json
校验 sha256
校验 closures 非空
返回 partial=true / timeout=true
```

模型提示词也明确写了：

```text
timed-out Mango call may return partial=true;
treat partial candidates as hypotheses, not a complete run
```

这样下一次 Mango 超时时，模型至少能拿到部分候选，再用静态工具复核，不会完全空手。

同时 Mango 工具支持收窄调用：

```text
mango(category, timeout_seconds, sink?, concise?)
```

- `sink`：只分析指定危险函数，例如 `doSystemCmd`；
- `concise=true`：减少输出，优先速度；
- 这两个参数都是可选的，不传就保持原来的完整分析。

## 还没解决

- Mango 全量分析仍然很慢；
- 还没有 `--sink` / `--concise` 这类收窄参数暴露给模型；
- 还没有验证“用 partial 候选继续分析”的完整闭环；
- 这条 pipeline 工具还没有进入 route 的默认 workflow（`local_execute` 仍然默认排除）。

## 结论

这轮证明了：

```text
在线 DeepSeek 会主动调用 Mango 这种完整 pipeline 工具；
Mango 超时后，agent 会回退到只读工具继续分析；
但完整 Mango 分析对 AC15 来说太慢，需要部分结果或收窄参数。
```
