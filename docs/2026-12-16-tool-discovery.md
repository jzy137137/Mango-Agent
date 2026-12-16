# 外部工具发现与受控接入（长期目标）

## 长期目标

让 Agent 能发现和接入更多开源/团队工具，但分阶段进行：

```text
阶段 1：工具发现与推荐（只推荐，不安装）
阶段 2：候选工具沙箱验证、版本固定、兼容性 smoke
阶段 3：半自动插件适配与测试
阶段 4：受控自主调用与证据边界
```

原则：

```text
不自动下载执行陌生工具
不自动安装依赖
不接 fwmap autopilot
不修改规则线
外部工具结果默认是线索，不是最终 evidence
strict guard 仍然是最终裁决
```

## 阶段 1：工具发现层（本轮已完成）

### 插件

```text
plugins/toolsearch/
  manifest.json
  plugin.py
  index.json
```

工具：

```text
plugin.toolsearch.search
  query      任务/能力查询（必填）
  capability 能力过滤（可选）
  limit      离线候选数量（1..20，默认 8）
  online     是否额外调用 GitHub 公共仓库搜索（默认 false）

plugin.toolsearch.list
  capability 可选

plugin.toolsearch.describe
  tool_id    索引 id 或 name
```

### 能力索引

`index.json` 当前有 15 个工具卡片：

```text
fwmap / Ghidra / radare2 / Rizin
Binwalk / unblob / EMBA
Semgrep / CodeQL / Joern
cve-bin-tool / NVD offline
angr / Qiling / Firmadyne
```

每张卡包含：

```text
id / name / repo / description
capabilities / keywords
languages / dependencies / platforms
license / maturity / cost / safety
local_status / integrated
recommended_for / caveats
```

离线候选会附带推荐理由：

```text
score
matched_terms
why_recommended
```

### 安全约束

所有结果都带：

```text
recommendation_only = true
install_allowed = false
hint_only = true
provenance = toolsearch
```

在线候选还会截断描述/主题，并附加：

```text
why_recommended = public GitHub repository search match; metadata only, not reviewed
trust = untrusted_external
```

插件不会：

```text
下载仓库
安装依赖
执行候选工具
修改本地环境
```

在线 GitHub 结果额外标记：

```text
source = github_search
trust = untrusted_external
```

只返回仓库元数据，不执行仓库内容。

### 已在本地验证

```text
离线检索：
  firmware source sink analysis → fwmap 排第一
  固件 反编译 + capability=decompile → Ghidra 排第一
  capability=firmware_unpack → binwalk / unblob

在线检索：
  query=firmware security analysis, online=true
  GitHub 返回 3 个候选，且标记 untrusted_external

测试：
  test_tool_search.py 9 条通过
  包含 Agent discovery 提示词中出现 toolsearch 的集成测试
  全量测试 321 条通过
```

### Agent 提示

discovery 模式新增通用提示：

```text
如果任务要求寻找候选工具/能力，可使用 discovery 插件；
结果只是推荐，不是安装或执行候选工具的许可。
```

没有写死 toolsearch；后续其他 discovery 插件也适用。

## 阶段 2：计划

```text
1. 从候选里选定工具
2. 沙箱/独立环境 clone
3. 固定 commit
4. 安装依赖
5. 在已知样本上跑 smoke
6. 记录许可证、依赖和失败模式
7. 输出“可接入/不建议接入”结论
```

只有通过后才进入适配器。

## 阶段 3：计划

```text
1. 生成 manifest.json + plugin.py 草稿
2. 以只读、超时、JSON 输出为约束
3. 加测试和 smoke
4. 结果统一 hint_only / provenance
5. 人工审阅后注册
```

## 阶段 4：计划

```text
模型按任务语义选择已注册工具
→ 证据账本
→ strict guard
→ supported / insufficient
```

外部工具结果不能直接绕过 strict guard。

## 当前边界

```text
阶段 1 已完成
阶段 2/3/4 尚未开始
不自动安装、不自动执行
GitHub 搜索结果未做可信度/许可证人工审核
```

## 下一步

```text
1. IDA 可用后，跑一次 Agent 工具发现 smoke：
   确认 Agent 会自主调用 plugin.toolsearch.search
2. 进入阶段 2：选一个候选工具做沙箱验证
3. 再决定是否适配为插件
```
