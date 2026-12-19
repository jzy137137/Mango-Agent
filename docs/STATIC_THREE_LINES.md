# 静态分析三条线：规则、大工具、小工具

本文只讲 **静态部分** 的三条线，帮助第一次读这个仓库的人先建立整体图，再回到代码。

> 三条线不是三个阶段，而是三种证据来源：可以单独使用，也可以在同一次分析里组合。

## 1. 先看总图

```mermaid
flowchart LR
    ELF["目标 ELF<br/>+ IDA 数据库<br/>+ 可选 rootfs"] --> R["① 规则线<br/>确定性静态规则"]
    ELF --> B["② 大工具线<br/>外部完整工具 / 联网检索"]
    ELF --> S["③ 小工具线<br/>Agent 本地 IDA 查询"]

    R --> RO["keep / review / demoted<br/>filtered / unresolved"]
    B --> BO["外部候选、链、报告<br/>tool_reported / external_report"]
    S --> SO["supported / contradicted<br/>insufficient_evidence"]

    RO --> M["人工可复核的静态结论"]
    BO --> M
    SO --> M

    M --> DYN["可选：动态验证 / 观察<br/>不属于本文的静态三条线"]
```

三条线的一句话区别：

| 线 | 谁在驱动 | 主要问题 | 产出 |
|---|---|---|---|
| ① 规则线 | 确定性规则，无模型 | 已知链是否达到 keep / review / demoted / filtered | 函数级或链级分级 |
| ② 大工具线 | 外部完整工具，可选联网/外部检索 | 让一个成熟工具一次性给出候选、链或报告 | 外部候选/链/报告 |
| ③ 小工具线 | LLM Agent 按证据缺口选工具 | 针对某个函数补齐输入、传播、校验、可达性证据 | supported / contradicted / insufficient |

---

## 2. ① 规则线

入口通常是：

```powershell
python -X utf8 agent.py study <ELF> --address 0x... [--model] [--dynamic]
```

`--model` 是可选的事实复核；不加模型也能跑纯规则。

链引擎可显式选择，或用 `--chain-engine auto`：先用 `statement`，只有在
`statement` 没有链时才回退 `hybrid`（may-flow + backward）。

```mermaid
flowchart TD
    A["入口<br/>study --address<br/>或 batch --method study"] --> B["读目标函数<br/>decompile / callers / xrefs"]
    B --> C["链提取<br/>flow_analysis / backward_slice / ctree_taint"]
    C --> D["证据补齐<br/>endpoint_analysis / auth_catalog / page_endpoint_analysis"]
    D --> E["可选：模型事实复核<br/>只做链事实，不替代规则"]
    E --> F["rule_gate 链级规则<br/>source / guard / sink / reachability"]
    F --> G["function_keep 函数级聚合"]
    G --> H["function_judge<br/>+ entry_chain 入口过滤"]
    H --> I["最终分级<br/>keep / review / demoted / filtered / unresolved"]
    I --> J["dynamic_queue<br/>只取 keep 代表链"]
```

### 规则线内部顺序

```text
目标函数
  → 反编译/调用者/xref
  → 提链（数据流、反向切片、ctree）
  → 端点、鉴权、网页参数、来源证据
  → 可选模型事实复核
  → rule_gate（链级规则）
  → function_keep（函数级聚合）
  → function_judge（弱 keep 降级）
  → entry_chain（入口过滤）
  → 分级 + dynamic_queue
```

### 读代码时看哪里

```text
入口：            agent.py 的 study 分支
流水线：          mango/tools/study_pipeline.py
提链/切片：       mango/analysis/
规则确认：        mango/rules/rule_gate.py
函数级 keep：     mango/rules/function_keep.py
函数级判决：      mango/rules/function_judge.py
入口过滤：        mango/rules/entry_chain.py
批量候选：        mango/tools/batch_analysis.py
```

### 输出含义

```text
keep        规则确认可保留
review      有线索但证据还不完整，需要复核
demoted     规则明确降级
filtered    被入口/只读/不相关等规则过滤
unresolved  证据不足或链不完整
```

---

## 3. ② 大工具线（外部完整工具 / 联网检索）

这里所谓的“大工具”是 **外部完整工具**：调用一次，返回一批候选、链或一份完整报告。

当前 `main` 里能看到的入口有三类：

```text
1. Mango 外部工具
   mango 工具：由 ExternalTool 调用本机 Mango CLI
   常见入口：review --binary <ELF>
             explore --allow-mango
             analyze

2. 插件/完整工具
   PluginRegistry：plugins/*/manifest.json + 入口
   常见入口：agent.py tools / plugin
   工具名：plugin.dynamic.* 等

3. 离线 CVE 名称核对
   cve-db-build / cve-verify
   使用本机 data/nvd.sqlite3 离线索引
```

```mermaid
flowchart TD
    A["Agent / 用户请求外部完整工具"] --> B{"工具类型"}
    B -->|Mango| C["ExternalTool<br/>mango: cmdi / overflow"]
    B -->|插件完整工具| D["PluginRegistry<br/>plugin.*"]
    B -->|CVE 名称核对| E["离线 NVD 索引<br/>cve-db-build / cve-verify"]

    C --> F["外部完整工具执行"]
    D --> F
    F --> G["返回候选 / 链 / 报告"]
    G --> H["记录证据<br/>tool_reported / external_report"]
    L["联网搜索 / 外部检索<br/>（当前 main 未内置；插件/外部工具接入）"] -.-> H
    H --> I{"怎么用这个结果"}
    I -->|完整工具结果可采信| J["进入报告 / 人工复核"]
    I -->|只是线索| K["hint，不直接支持 supported"]
```

### 大工具线的边界

```text
Mango：
  要显式绑定 ELF 或 --allow-mango
  有独立调用次数/超时上限
  输出仍是静态候选，不是已确认漏洞

插件：
  通过 manifest 声明工具和参数
  由独立进程执行，结果进入证据账本

CVE：
  只按函数名/路由名做离线名称核对
  不联网下载 NVD 数据，不替代代码核验
```

### 关于“联网搜寻”

当前 `main` 没有内置独立的在线 Web 搜索工具；已有的是：

```text
模型 API：用于推理，不是搜索证据
Mango / 插件：外部完整工具
CVE：本地离线索引
```

如果后续通过外部插件接入联网搜索，建议在流程里明确标注为：

```text
外部线索（hint）
  → 不能单独当代码证据
  → 需要本地小工具或规则证据闭合
```

---

## 4. ③ 小工具线（Agent 本地 IDA 查询）

小工具是 Agent 在分析一个函数时按需调用的本地只读查询。

```text
本地 IDA 小工具：
  decompile
  callers / callees / xrefs
  function_by_name / function_at
  strings / functions / string_page

插件小工具：
  plugin.*（例如动态插件）

可选大工具：
  mango（仅绑定/允许时）
```

```mermaid
sequenceDiagram
    participant U as 任务
    participant A as Agent 模型
    participant T as 小工具（IDA / 插件）
    participant E as 证据账本

    U->>A: 目标函数 + 问题 + 预算
    loop 有界循环
        A->>A: 判断还缺什么证据
        A->>T: tool request JSON
        T-->>E: 成功或失败的结果
        E-->>A: 更新可用证据
        A->>A: 继续查或 finish
    end
    A->>U: supported / contradicted / insufficient + 证据引用
```

### 小工具线的约束

```text
工具请求必须符合白名单和参数格式
地址/名称/分页参数有校验
工具执行前核对 ELF 与 IDA 的 SHA256
重复请求会被拒绝
工具次数和轮数受预算限制
finish 只能引用成功证据
证据不足只能 insufficient_evidence
```

### 三种结论

```text
supported             成功证据支持静态风险假设
contradicted          成功证据表明该路径不成立
insufficient_evidence 证据不足或预算耗尽
```

注意：`supported` 是静态风险假设，不等于已确认漏洞。

---

## 5. 三条线怎么合并

```mermaid
flowchart TD
    R["规则线结果<br/>keep / review / demoted / filtered / unresolved"] --> MIX["人工可复核的结论"]
    B["大工具结果<br/>候选 / 链 / 报告 / 线索"] --> MIX
    S["小工具结果<br/>supported / contradicted / insufficient"] --> MIX
    MIX --> OUT["report.json / report.md<br/>+ findings / candidates"]
    OUT --> DYN["可选：动态验证 / 观察"]
```

推荐的阅读顺序：

```text
只想看规则为什么 keep：
  ① 规则线 → study_pipeline → rule_gate → function_keep

只想看 Agent 怎么找证据：
  ③ 小工具线 → agent.py → IDA.execute → validate_finish

只想看外部工具怎么接：
  ② 大工具线 → external_tool.py / plugin_system.py / plugins/

想看整体：
  总图 → 三条线 → 输出状态
```

---

## 6. 命令与线路对照

| 命令 | 主要线路 | 是否可选模型/外部工具 |
|---|---|---|
| `agent.py study ... --address ...` | ① 规则线 | `--model` 可选事实复核 |
| `agent.py batch ...` | ③ 小工具线（+ 可选 `--method study` 走规则线） | 默认不启用 Mango |
| `agent.py review --results ...` | ② 大工具告警 + ③ 小工具复核 | `--binary` 可绑定 Mango |
| `agent.py explore ...` | ③ 小工具线 | `--allow-mango` 可选 |
| `agent.py analyze ...` | ② 大工具线（Mango） | 显式调用 |
| `agent.py cve-verify ...` | 外部名称核对（离线） | 使用本地 NVD 索引 |
| `agent.py plugin test / tools` | ② 插件/完整工具 | 查看注册工具 |

## 7. 常见误解

```text
误解 1：三条线必须一起跑
  实际：可以单用；规则线可以纯规则跑，Agent 可以单独探索。

误解 2：大工具结果等于漏洞结论
  实际：大工具也给候选/报告；最终仍需规则或人工复核。

误解 3：小工具 supported 等于漏洞确认
  实际：supported 是静态风险假设；动态验证才给出运行证据。

误解 4：CVE 核对是联网搜索
  实际：当前是本地离线 NVD 索引，只做名称级核对。

误解 5：动态验证属于规则线
  实际：动态验证是规则线 keep 之后的独立阶段，不属于静态三条线。
```
