# 工具检索与工具发现 · 简要说明

日期：2026-12-22  
分支：`agent/online-deepseek`

## 一句话

Mango Agent 的“大工具线”现在支持：**先从离线索引或联网检索找到合适的固件分析工具，再用一个轻量 Agent 模式调用已接入工具完成任务**。外部工具结果只是线索（hint），不是漏洞确认。

## 现在有什么

- 离线工具索引：**17 个**（原 15 个 + 新接入的 `firmware-auditor`、`fwsift`）
- 两个已接入、可直接调用的只读插件：

```text
plugin.firmware-auditor.scan(rootfs)   固件 rootfs 静态安全姿态审计（ELF 加固/权限/密钥等）
plugin.fwsift.scan(rootfs)             离线 quick-check 扫描器（默认口令/密钥/加固/SBOM 等）
```

- 两个入口：`toolsearch`（检索与能力卡 CLI）、`tool-discover`（轻量工具发现 Agent）

## 用法 1：toolsearch（找工具 + 能力卡）

```powershell
# 离线：只查本地索引，不花钱
python -X utf8 agent.py toolsearch "firmware unpacking" --capability firmware_unpack

# 联网：GitHub + 网页检索，结果落盘（JSON + Markdown）
python -X utf8 agent.py toolsearch "firmware static analysis" --capability static_analysis `
  --online --sources github,web --max-queries 2 --limit 8 --out runs/tool-search-demo

# 对前 2 个新候选抓页面并生成能力卡（默认规则摘要）
python -X utf8 agent.py toolsearch "firmware static analysis" --capability static_analysis `
  --online --max-queries 2 --cards 2 --out runs/tool-search-demo
```

输出目录：`tool-discovery.json`（完整结构化结果）和 `tool-discovery.md`（离线命中 / 联网统计 / 新候选 / 已收录 / 能力卡）。

要点：

```text
默认离线，--online 才联网
默认每个来源 1 条短查询；--max-queries 2 对“静态分析”类查询增益明显
DeepSeek Search / Fetch 约 5 元 / 1000 次成功请求；GitHub 搜索免费；缓存 7 天
--cards N 只处理 top N 个新候选（0..5，默认 0）
能力卡默认规则摘要（0 模型费用）；可选本地 OpenAI 兼容模型（见下）
```

## 用法 2：tool-discover（轻量 Agent）

```powershell
python -X utf8 agent.py tool-discover "先检索适合固件 rootfs 静态审计的工具，再对 D:\chatgpt\ac15-reference\squashfs-root 做只读扫描，最后给出工具推荐" `
  --objective fast --max-rounds 4 --max-tools 8 `
  --tools "plugin.toolsearch.search,plugin.firmware-auditor.scan,plugin.fwsift.scan"
```

特点：

```text
不需要 IDA、不需要二进制
只允许调用已注册插件；不要求 extract_chains / entry_role 等漏洞链证据
只能 finish 为 insufficient_evidence；拒绝 supported / contradicted
结果带结构化 tool_recommendations
默认禁止联网（toolsearch online=true / fetch 会被 gate 拒绝）；--allow-online 才放行
```

实测（3 轮完成）：

```text
模型请求 3 次；工具调用 2 次；失败 0；耗时 11.5 秒
toolsearch（offline）→ firmware-auditor.scan → finish
扫描 AC15 rootfs：613 条发现（critical 249 / high 1 / medium 361 / low 1 / info 1）
给出 4 条工具推荐：firmware-auditor（已用）、fwsift / fwmap / cve-bin-tool（未用，带原因）
review = insufficient_evidence
```

对比旧 `auto` 流程：同一类任务要 4 轮（budget_exhausted）或 6 轮（补本地取证）；现在 **3 轮、2 个工具调用、0 失败**。

## 能力卡与“小模型”

- 能力卡：抓候选页面 → 提取摘要、能力标签、许可证猜测、注意事项；页面与卡片都缓存
- 默认 **规则摘要**（纯本地、不调用任何模型）
- 可选 **本地 OpenAI 兼容模型**（如 Ollama / LM Studio）：

```powershell
$env:TOOLSEARCH_LOCAL_MODEL_URL = "http://127.0.0.1:11434/v1"
$env:TOOLSEARCH_LOCAL_MODEL = "qwen2.5:3b"
python -X utf8 agent.py toolsearch "firmware static analysis" --capability static_analysis `
  --online --max-queries 2 --cards 2 --local-model
```

未配置或本地模型失败时会自动回退规则摘要并记录原因。  
**当前本机没有安装本地模型运行时**（无 ollama / llama.cpp / LM Studio / vLLM，也没有本地 gguf），所以本轮能力卡全部是规则摘要，0 模型费用。

## 安全边界与成本

```text
联网结果只是 hint：hint_only=true、untrusted_external、recommendation_only=true
不下载、不安装、不执行候选工具；不自动接入
外部工具结果不能单独支撑 supported；strict guard 不变
不按固件名硬编码，不用 CVE 真值标签做路由
当前 17 条索引；firmware-auditor、fwsift 的 integrated=true
目前只在 agent/online-deepseek；main 未合并
```

本轮参考成本：

```text
六查询基准：6 次 DeepSeek Search ≈ ¥0.03；GitHub 免费
第二轮 A/B：增量 2 次 Search ≈ ¥0.01
能力卡演示：2 次 Fetch ≈ ¥0.01
之后缓存复跑：¥0
tool-discover 演示：3 次模型请求，0 次 Search/Fetch（粗估 ¥0.05–0.1）
```

## 已知边界

- 设备模拟器、游戏/掌机、聚合页已规则过滤；重复页面按仓库名合并；仍有少量边缘候选
- `firmware emulation` 第二轮查询收益有限；静态分析类值得开 `--max-queries 2`
- 能力卡是单页规则摘要（页面截断 4000 字），许可证可能 unknown；仍需人工复核
- `tool-discover` 不替代 `auto` / `study` 的漏洞分析，只负责工具发现、调用与汇报
- 完整技术细节见 `docs/2026-12-22-工具检索联网升级.md`
