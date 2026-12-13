# ModelLens

**ModelLens** 是一个固件静态分析原型：以 IDA 反编译出的数据流链为主对象，用确定性规则收敛候选，再用大模型做歧义链的证据取证和解释。

它不是“把模型当裁判”，而是：

```text
规则负责收敛
模型负责取证
函数级过滤负责最终候选
动态负责验证
```

---

## 1. 两种运行模式

### 模式 A：无模型（规则模式）

```mermaid
flowchart TD
    A[固件 rootfs] --> B[攻击面扫描 surface_scan]
    B --> C[危险符号 xref]
    C --> D[333 个候选函数]
    D --> E[IDA 反编译]
    E --> F[flow_analysis 找链]
    F --> G[evidence_adapter 补证据]
    G --> H[rule_gate 规则门]
    H --> I[函数级 keep]
    I --> J[form/from + 非 config 过滤]
    J --> K[dynamic-queue]
```

特点：

- 确定性、可复现；
- 不依赖模型 API；
- 输出的是 keep 函数及其代表链；
- 动态模块已接入；Windows 上没有 qemu-user 时只生成 PoC，Linux + qemu-user-static 才执行。

### 模式 B：有模型（取证模式）

```mermaid
flowchart TD
    A[规则门 remaining ambiguous chains] --> B[构造 packet / prompt]
    B --> C{LLM 判断}
    C -->|需要证据| D[调用注册工具]
    D --> E[工具结果写入 evidence ledger]
    E --> B
    C -->|输出 facts| F[fact validation / SOP]
    F --> G[controller review status]
    G --> H[keep_rules / function_keep]
    H --> I[form/from + 非 config]
    I --> J[dynamic-queue]
```

模型只处理：

```text
rule_gate 没有 demote 的歧义链
```

模型输出：

```text
input_controlled
propagation
guard_effective
shell_execution / capacity
reachable
```

每个 definite 事实必须带：

```text
evidence_id + statement
```

模型可以返回：

```json
{"action":"tools","requests":[
  {"tool":"decompile","args":{"address":"0x2ba8c"}},
  {"tool":"callees","args":{"address":"0x2ba8c"}}
]}
```

工具执行后，证据进入账本，模型再判断。

### 单事实取证模式

开启：

```json
"focused_facts": true
```

模型不再一次回答五类事实，而是每个事实单独提问：

```text
input_controlled
propagation
guard_effective
shell_execution / capacity
reachable
```

每次只给固定证据目录，要求：

```text
definite answer 必须引用 evidence_id + statement
没有证据只能答 unknown
```

确定性约束：

```text
source 是 wrapper/表 → input_controlled = unknown
source 是 config → 不允许 input_controlled = yes
端点未映射 → reachable = unknown
非命令 sink → shell_execution = unknown
非内存 sink → write_exceeds_capacity = unknown
via 不在 sink 参数 → propagation = unknown
```

这样模型不会把“wrapper 来源未证明”答成 no，也不会把“端点未映射”答成 yes。

这样模型不会用“整体印象”同时影响五个判断。

---

## 2. 为什么模型不直接定 keep

模型目前仍有：

```text
unknown
误判 guard
漏 wrapper
采样波动
```

因此最终 keep 不交给模型：

```text
rule_gate          → 链级 keep / demoted
function_keep      → 函数级 keep
form/from + config → 最终过滤
```

模型只影响：

```text
review_status
evidence ledger
missing evidence
解释文本
```

这保证：

```text
模型答错，不会直接把候选集带偏
```

### Agent 层（review / explore 循环）

`review --mode api`、`explore --mode api` 和 `batch` 的 legacy 路径共用一个有界取证循环：

```text
request_packet → 模型决策 → 闸门（工具/地址/去重）→ 证据账本 → finish 校验 → 报告
```

三条确定性边界：

- 模型只能提议，不能执行工具，也不决定 keep；
- 工具必须在本次 allowlist 内，地址必须来自本轮成功证据或任务范围；
- 结论只能引用成功证据；失败请求不能作为证据。

闸门、跨运行记忆、决策轨迹和 `--tools` / `--scope` 的实现与设计见
[agent_layer/README.md](agent_layer/README.md)；任务对象、工具路由和报告协议见
[docs/单Agent与工具路由开发设计.md](docs/单Agent与工具路由开发设计.md)。

---

## 3. 当前流程的输入输出

### 输入

```text
固件 rootfs
ELF（当前以 httpd 为主）
```

### 中间产物

```text
候选函数
source → propagation → sink 链
via / sink_args / guard / memory_write
端点证据
鉴权证据
数据流参考
```

### 输出

```text
report.json
report.md
keep.json
dynamic-queue.json
dynamic.json
dynamic.md
```

`keep.json`：

```json
{
  "function": "formWriteFacMac",
  "address": "0x451a8",
  "decision": "keep",
  "representative": {
    "source_api": "sub_2BA8C",
    "sink": "doSystemCmd",
    "via": "v2"
  },
  "features": {
    "endpoint_mapped": true,
    "auth_status": "unprotected",
    "source_provenance": "external_wrapper",
    "guard_with_via": false
  }
}
```

`dynamic-queue.json`：

```json
[
  {
    "function": "formWriteFacMac",
    "address": "0x451a8",
    "chain_index": 0,
    "source": "sub_2BA8C",
    "sink": "doSystemCmd",
    "via": "v2"
  }
]
```

---

## 4. 当前 AC15 结果

```text
候选函数：333
有链函数：134
过滤前 keep：93
过滤后 keep：27
目标覆盖：20/24
动态队列：27
```

说明：

- `form/from + 非 config` 是为了压缩范围；
- 这不是 24/24 或 25/25；
- 剩余 4 个目标需要在后续版本补链/补特征；
- 动态模块已接入，但本机 Windows 没有 qemu-user，默认只生成 PoC；
- 动态执行需要在 Linux + qemu-user-static/chroot 上跑。

### CVE 适用性

名称命中不等于适用。`cve_applicability.py` 先判断产品身份，再比较版本：

```text
matched           产品与版本均匹配
product_mismatch  产品身份不匹配
out_of_range      产品匹配，版本不在范围内
needs_check       缺版本/CPE 信息，待核对
not_covered       本次数据未覆盖
```

AC15 15.03.05.19 的 27 个 keep 函数：

```text
matched：8
out_of_range：12
product_mismatch：7
needs_check：0
not_covered：0
```

名称命中 27/27，但版本适用只有 8/27。

### 观察包 / verdict / fwbench

```text
observation.py  构建/校验/attach 离线观察包
verdict.py      候选 / CVE 适用候选 / 已观察 / 已排除 / 未分析
health.py       健康摘要和缺口
fwbench.py      固定用例评测
components.py   从 rootfs 读组件和版本
```

观察包不执行固件；VM/host 产出 payload 后打包。

---

## 5. 目录

```text
agent.py                 主 CLI / MCP 工具入口
agent_layer/             agent 层：闸门、跨运行记忆、设计文档与测试
study_pipeline.py        单函数分析主流程
flow_analysis.py         IDA 伪代码 may-flow 链提取
backward_slice.py        sink 驱动反向 def-use 切片（原型）
chain_schema.py          链的 canonical 字段契约
evidence_adapter.py      端点/鉴权/数据流证据适配
reference_labels.py      只用于评测的参考标签
rule_gate.py             链级确定性规则门
keep_rules.py            链级 keep/demoted
function_keep.py         函数级 keep、特征、动态队列
evidence.py              证据账本
controller.py            事实/SOP 到 review status
firmware_scan.py         攻击面扫描入口
surface_scan/            攻击面扫描实现
triage.py                分诊
cve_verification.py      CVE 名称核查
dynamic_rules.py         动态判定规则
dynamic_runner.py        动态执行器
poc_build.py             Study 链 → PoC/请求
```

---

## 6. 快速运行

```powershell
python agent.py study <binary> --address 0x451a8 --depth 2
```

开启模型：

```powershell
python agent.py study <binary> --address 0x451a8 --depth 2 --model
```

静态跑完直接接动态：

```powershell
python agent.py study <binary> --address 0x451a8 --depth 2 --model `
  --dynamic --rootfs <rootfs> --port 80
```

路由规划（当前只输出 `agent-route/1`，不执行分析）：

```powershell
python agent.py route "批量检查所有 system 调用" --binary <elf>
python agent.py route "审查候选" --results <mango-results.json>
python agent.py route "帮我看看" --binary <elf> --model
```

把 route 写入文件后交给对应工作流：

```powershell
python agent.py route "自主寻找命令注入" --binary <elf> --write runs\route.json
python agent.py explore <elf> --route runs\route.json
```

路由协议评估（不需要 IDA/模型）：

```powershell
python -m agent_layer.evaluation
```

对已有 Study 目录单独跑动态：

```powershell
python agent.py dyn <study-dir> --rootfs <rootfs> --port 80
python agent.py dyn <study-dir> --dry-run
```

前提：

```text
IDA MCP 可用
模型 API 可用
config.json 已配置
动态执行需要 Linux + qemu-user-static / chroot
```

复制 `config.example.json` 为 `config.json`，填入自己的 IDA 地址和模型配置。

---

## 7. 当前限制

```text
Windows 上没有 qemu-user，只能生成 PoC，状态 not-run
fromAdvSetLanip 仍无链
目标覆盖 20/24
模型 facts 尚未回灌到 keep 规则
动态还没在 Linux 上做完整回归
```

---

## 8. Attribution

本项目的链提取方法参考了 `hhd-yry/fwmap` 的 M3 思路，规则门和部分证据适配在其基础上改写。上游许可见 `NOTICE.md`。
