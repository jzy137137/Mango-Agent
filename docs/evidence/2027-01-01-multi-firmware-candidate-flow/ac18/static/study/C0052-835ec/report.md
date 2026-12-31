# 三阶段静态分析

## 优先核验

> **最高优先级：链 0 — high（70/100）**
> 静态结论：weak。优先级只表示先核查，不等于漏洞确认。
> 路径：sub_2BA8C → strcpy（GetParentControlInfo @ 0x835ec）
> 理由：外部输入候选；存在源到危险操作的传播链；涉及内存写入操作 strcpy；模型未发现有效保护；找到入口到处理函数的注册映射；访问控制仍需单独核验

- 优先级分布：高 1，中 0，低 0，未生成 21。
- 候选链：22；断点：98；端点线索：1
- 复核完成 21 条（其中证据不足 0 条），预算用尽 0 条，执行失败 0 条，未复核 1 条。
- 私有函数线索：63 个输入候选，72 个危险函数包装候选（均为弱线索）
- 工具动作：64；模型请求：5
- 映射与访问条件分别记录，未执行动态验证。


## 固件适配体检

- 端点字符串：33 个；入口过滤：启用
- 入口策略：registration（medium）
- 诱导汇（命令执行包装）：72 个
- 来源分布：{'external_input_candidate': 5, 'controllability_unverified': 17}；未知占比：0.773
- 结论：未知来源占比超过 70%：来源规则不适用于该固件，相关链进复核层

## 待复核清单（分诊）

- 原始链 22 条 → 唯一危险点 14 个（压缩 1.57x）
- 按“函数 + sink API”聚合为 3 个复核组；组内可展开到具体语句。
- A 必看 1；B 快看 12；C 低优先 1；D 查漏 0
- 原始链全部保留；分桶只决定人工顺序，不是漏洞结论。
- `no_xrefs` 仅表示 IDA 未见引用，不等于死代码；需端点映射确认。
- `protected` 仅表示有鉴权动作，不证明鉴权实现正确。

| 桶 | 函数 | 危险调用 | 路径数 | 可达性 | 鉴权 | 来源 |
|---|---|---|---:|---|---|---|
| A | `0x835ec` @ 0x835ec | `strcpy` | 1 | mapped（(registered handler)） | protected | sub_2BA8C（external_input_candidate） |
| B | `0x835ec` @ 0x835ec | `memcpy` | 2 | mapped（(registered handler)） | protected | sub_41CD4（controllability_unverified）、sub_41C44（controllability_unverified） |
| B | `0x835ec` @ 0x835ec | `memcpy` | 2 | mapped（(registered handler)） | protected | sub_41CD4（controllability_unverified）、sub_41BE4（controllability_unverified） |
| B | `0x835ec` @ 0x835ec | `memcpy` | 2 | mapped（(registered handler)） | protected | sub_41CD4（controllability_unverified）、sub_41C44（controllability_unverified） |
| B | `0x835ec` @ 0x835ec | `memcpy` | 2 | mapped（(registered handler)） | protected | sub_41CD4（controllability_unverified）、sub_41BE4（controllability_unverified） |
| B | `0x835ec` @ 0x835ec | `memcpy` | 2 | mapped（(registered handler)） | protected | sub_41CD4（controllability_unverified）、sub_41C44（controllability_unverified） |
| B | `0x835ec` @ 0x835ec | `memcpy` | 2 | mapped（(registered handler)） | protected | sub_41CD4（controllability_unverified）、sub_41C44（controllability_unverified） |
| B | `0x835ec` @ 0x835ec | `memcpy` | 2 | mapped（(registered handler)） | protected | sub_41CD4（controllability_unverified）、sub_41C44（controllability_unverified） |
| B | `0x835ec` @ 0x835ec | `memcpy` | 2 | mapped（(registered handler)） | protected | sub_41CD4（controllability_unverified）、sub_41BE4（controllability_unverified） |
| B | `0x835ec` @ 0x835ec | `memcpy` | 1 | mapped（(registered handler)） | protected | sub_2BA8C（external_input_candidate） |
| B | `0x835ec` @ 0x835ec | `memcpy` | 1 | mapped（(registered handler)） | protected | sub_2BA8C（external_input_candidate） |
| B | `0x835ec` @ 0x835ec | `memcpy` | 1 | mapped（(registered handler)） | protected | sub_2BA8C（external_input_candidate） |
| B | `0x835ec` @ 0x835ec | `memcpy` | 1 | mapped（(registered handler)） | protected | sub_41CD4（controllability_unverified） |
| C | `0x835ec` @ 0x835ec | `fprintf` | 1 | mapped（(registered handler)） | protected | sub_2BA8C（external_input_candidate） |


## 动态验证队列（按可利用性排序）

函数级 keep 不能直接变成 PoC；下面是最值得先验证的链。

| 链 | 源参数 | 汇 | 参数位 | 优先级 | 理由 |
|---:|---|---|---:|---:|---|
| 0 | mac | strcpy | 1 | 5 | copy-sink, named-request-parameter |
| 1 | mac | fprintf | 2 | 1 | named-request-parameter |

## 链级结论（全部链保留，降级不删除）

函数级结论只是这张表的汇总；每条链都带着自己的结论、理由和缺失证据。

| 链 | 来源 | 汇 | 参数位 | 结论 | 理由 | 缺失证据 |
|---:|---|---|---:|---|---|---|
| 0 | sub_2BA8C | strcpy | 1 | keep | — | destination-capacity-unknown |
| 1 | sub_2BA8C | fprintf | 2 | keep | — | — |
| 2 | sub_2BA8C | memcpy | 0 | refuted | rule gate: taint-in-destination | destination-capacity-unknown |
| 3 | sub_41CD4 | memcpy | 0 | refuted | rule gate: unresolved-source | source-param-unknown, destination-capacity-unknown |
| 4 | sub_41C44 | memcpy | 2 | refuted | rule gate: unresolved-source | source-param-unknown, no-guard-evidence, destination-capacity-unknown |
| 5 | sub_41CD4 | memcpy | 0 | refuted | rule gate: unresolved-source | source-param-unknown, destination-capacity-unknown |
| 6 | sub_41BE4 | memcpy | 2 | refuted | rule gate: unresolved-source | source-param-unknown, no-guard-evidence, destination-capacity-unknown |
| 7 | sub_41CD4 | memcpy | 0 | refuted | rule gate: unresolved-source | source-param-unknown, destination-capacity-unknown |
| 8 | sub_41C44 | memcpy | 2 | refuted | rule gate: unresolved-source | source-param-unknown, no-guard-evidence, destination-capacity-unknown |
| 9 | sub_41CD4 | memcpy | 0 | refuted | rule gate: unresolved-source | source-param-unknown, destination-capacity-unknown |
| 10 | sub_41BE4 | memcpy | 2 | refuted | rule gate: unresolved-source | source-param-unknown, no-guard-evidence, destination-capacity-unknown |
| 11 | sub_2BA8C | memcpy | 0 | refuted | rule gate: taint-in-destination | destination-capacity-unknown |
| 12 | sub_41CD4 | memcpy | 0 | refuted | rule gate: unresolved-source | source-param-unknown, destination-capacity-unknown |
| 13 | sub_41C44 | memcpy | 2 | refuted | rule gate: unresolved-source | source-param-unknown, no-guard-evidence, destination-capacity-unknown |
| 14 | sub_2BA8C | memcpy | 0 | refuted | rule gate: taint-in-destination | destination-capacity-unknown |
| 15 | sub_41CD4 | memcpy | 0 | refuted | rule gate: unresolved-source | source-param-unknown, destination-capacity-unknown |
| 16 | sub_41C44 | memcpy | 2 | refuted | rule gate: unresolved-source | source-param-unknown, no-guard-evidence, destination-capacity-unknown |
| 17 | sub_41CD4 | memcpy | 0 | refuted | rule gate: unresolved-source | source-param-unknown, destination-capacity-unknown |
| 18 | sub_41C44 | memcpy | 2 | refuted | rule gate: unresolved-source | source-param-unknown, no-guard-evidence, destination-capacity-unknown |
| 19 | sub_41CD4 | memcpy | 0 | refuted | rule gate: unresolved-source | source-param-unknown, destination-capacity-unknown |
| 20 | sub_41BE4 | memcpy | 2 | refuted | rule gate: unresolved-source | source-param-unknown, no-guard-evidence, destination-capacity-unknown |
| 21 | sub_41CD4 | memcpy | 0 | refuted | rule gate: unresolved-source | source-param-unknown, destination-capacity-unknown |
## 人工证据复核

### 链 0

- 现有证据能否确认输入由谁控制？ **证据不足**
- 各处引用是否描述同一个数据值及其后续变化？ **模型记录为是**
  - 证据 E0001，语句 21
    > src = sub_2BA8C((int)a1, (int)"mac", (int)&unk_EDB68)
  - 证据 E0001，语句 24
    > strcpy((char *)s + 2, src)
- 检查约束的是同一个值吗？它会影响后续操作吗？ **模型记录为否**
  - 证据 E0001，语句 21
    > src = sub_2BA8C((int)a1, (int)"mac", (int)&unk_EDB68)
  - 证据 E0001，语句 24
    > strcpy((char *)s + 2, src)
  - 证据 E0001，语句 25
    > if ( sub_834D0(0, &v14, s) == -1 )
- 写入大小与可用容量各有哪条证据？ **模型记录为是**
  - 证据 E0001，语句 21
    > src = sub_2BA8C((int)a1, (int)"mac", (int)&unk_EDB68)
  - 证据 E0001，语句 22
    > s = malloc(0x254u)
  - 证据 E0001，语句 24
    > strcpy((char *)s + 2, src)
- 代码执行到使用位置需要满足什么条件？ **证据不足**

### 链 1

未请求模型复核

未进入每函数 group sink 选择，未调用模型

### 链 2

- 现有证据能否确认输入由谁控制？ **尚无记录**
- 各处引用是否描述同一个数据值及其后续变化？ **尚无记录**
- 检查约束的是同一个值吗？它会影响后续操作吗？ **尚无记录**
- 写入大小与可用容量各有哪条证据？ **尚无记录**
- 代码执行到使用位置需要满足什么条件？ **尚无记录**

### 链 3

- 现有证据能否确认输入由谁控制？ **尚无记录**
- 各处引用是否描述同一个数据值及其后续变化？ **尚无记录**
- 检查约束的是同一个值吗？它会影响后续操作吗？ **尚无记录**
- 写入大小与可用容量各有哪条证据？ **尚无记录**
- 代码执行到使用位置需要满足什么条件？ **尚无记录**

### 链 4

- 现有证据能否确认输入由谁控制？ **尚无记录**
- 各处引用是否描述同一个数据值及其后续变化？ **尚无记录**
- 检查约束的是同一个值吗？它会影响后续操作吗？ **尚无记录**
- 写入大小与可用容量各有哪条证据？ **尚无记录**
- 代码执行到使用位置需要满足什么条件？ **尚无记录**

### 链 5

- 现有证据能否确认输入由谁控制？ **尚无记录**
- 各处引用是否描述同一个数据值及其后续变化？ **尚无记录**
- 检查约束的是同一个值吗？它会影响后续操作吗？ **尚无记录**
- 写入大小与可用容量各有哪条证据？ **尚无记录**
- 代码执行到使用位置需要满足什么条件？ **尚无记录**

### 链 6

- 现有证据能否确认输入由谁控制？ **尚无记录**
- 各处引用是否描述同一个数据值及其后续变化？ **尚无记录**
- 检查约束的是同一个值吗？它会影响后续操作吗？ **尚无记录**
- 写入大小与可用容量各有哪条证据？ **尚无记录**
- 代码执行到使用位置需要满足什么条件？ **尚无记录**

### 链 7

- 现有证据能否确认输入由谁控制？ **尚无记录**
- 各处引用是否描述同一个数据值及其后续变化？ **尚无记录**
- 检查约束的是同一个值吗？它会影响后续操作吗？ **尚无记录**
- 写入大小与可用容量各有哪条证据？ **尚无记录**
- 代码执行到使用位置需要满足什么条件？ **尚无记录**

### 链 8

- 现有证据能否确认输入由谁控制？ **尚无记录**
- 各处引用是否描述同一个数据值及其后续变化？ **尚无记录**
- 检查约束的是同一个值吗？它会影响后续操作吗？ **尚无记录**
- 写入大小与可用容量各有哪条证据？ **尚无记录**
- 代码执行到使用位置需要满足什么条件？ **尚无记录**

### 链 9

- 现有证据能否确认输入由谁控制？ **尚无记录**
- 各处引用是否描述同一个数据值及其后续变化？ **尚无记录**
- 检查约束的是同一个值吗？它会影响后续操作吗？ **尚无记录**
- 写入大小与可用容量各有哪条证据？ **尚无记录**
- 代码执行到使用位置需要满足什么条件？ **尚无记录**

### 链 10

- 现有证据能否确认输入由谁控制？ **尚无记录**
- 各处引用是否描述同一个数据值及其后续变化？ **尚无记录**
- 检查约束的是同一个值吗？它会影响后续操作吗？ **尚无记录**
- 写入大小与可用容量各有哪条证据？ **尚无记录**
- 代码执行到使用位置需要满足什么条件？ **尚无记录**

### 链 11

- 现有证据能否确认输入由谁控制？ **尚无记录**
- 各处引用是否描述同一个数据值及其后续变化？ **尚无记录**
- 检查约束的是同一个值吗？它会影响后续操作吗？ **尚无记录**
- 写入大小与可用容量各有哪条证据？ **尚无记录**
- 代码执行到使用位置需要满足什么条件？ **尚无记录**

### 链 12

- 现有证据能否确认输入由谁控制？ **尚无记录**
- 各处引用是否描述同一个数据值及其后续变化？ **尚无记录**
- 检查约束的是同一个值吗？它会影响后续操作吗？ **尚无记录**
- 写入大小与可用容量各有哪条证据？ **尚无记录**
- 代码执行到使用位置需要满足什么条件？ **尚无记录**

### 链 13

- 现有证据能否确认输入由谁控制？ **尚无记录**
- 各处引用是否描述同一个数据值及其后续变化？ **尚无记录**
- 检查约束的是同一个值吗？它会影响后续操作吗？ **尚无记录**
- 写入大小与可用容量各有哪条证据？ **尚无记录**
- 代码执行到使用位置需要满足什么条件？ **尚无记录**

### 链 14

- 现有证据能否确认输入由谁控制？ **尚无记录**
- 各处引用是否描述同一个数据值及其后续变化？ **尚无记录**
- 检查约束的是同一个值吗？它会影响后续操作吗？ **尚无记录**
- 写入大小与可用容量各有哪条证据？ **尚无记录**
- 代码执行到使用位置需要满足什么条件？ **尚无记录**

### 链 15

- 现有证据能否确认输入由谁控制？ **尚无记录**
- 各处引用是否描述同一个数据值及其后续变化？ **尚无记录**
- 检查约束的是同一个值吗？它会影响后续操作吗？ **尚无记录**
- 写入大小与可用容量各有哪条证据？ **尚无记录**
- 代码执行到使用位置需要满足什么条件？ **尚无记录**

### 链 16

- 现有证据能否确认输入由谁控制？ **尚无记录**
- 各处引用是否描述同一个数据值及其后续变化？ **尚无记录**
- 检查约束的是同一个值吗？它会影响后续操作吗？ **尚无记录**
- 写入大小与可用容量各有哪条证据？ **尚无记录**
- 代码执行到使用位置需要满足什么条件？ **尚无记录**

### 链 17

- 现有证据能否确认输入由谁控制？ **尚无记录**
- 各处引用是否描述同一个数据值及其后续变化？ **尚无记录**
- 检查约束的是同一个值吗？它会影响后续操作吗？ **尚无记录**
- 写入大小与可用容量各有哪条证据？ **尚无记录**
- 代码执行到使用位置需要满足什么条件？ **尚无记录**

### 链 18

- 现有证据能否确认输入由谁控制？ **尚无记录**
- 各处引用是否描述同一个数据值及其后续变化？ **尚无记录**
- 检查约束的是同一个值吗？它会影响后续操作吗？ **尚无记录**
- 写入大小与可用容量各有哪条证据？ **尚无记录**
- 代码执行到使用位置需要满足什么条件？ **尚无记录**

### 链 19

- 现有证据能否确认输入由谁控制？ **尚无记录**
- 各处引用是否描述同一个数据值及其后续变化？ **尚无记录**
- 检查约束的是同一个值吗？它会影响后续操作吗？ **尚无记录**
- 写入大小与可用容量各有哪条证据？ **尚无记录**
- 代码执行到使用位置需要满足什么条件？ **尚无记录**

### 链 20

- 现有证据能否确认输入由谁控制？ **尚无记录**
- 各处引用是否描述同一个数据值及其后续变化？ **尚无记录**
- 检查约束的是同一个值吗？它会影响后续操作吗？ **尚无记录**
- 写入大小与可用容量各有哪条证据？ **尚无记录**
- 代码执行到使用位置需要满足什么条件？ **尚无记录**

### 链 21

- 现有证据能否确认输入由谁控制？ **尚无记录**
- 各处引用是否描述同一个数据值及其后续变化？ **尚无记录**
- 检查约束的是同一个值吗？它会影响后续操作吗？ **尚无记录**
- 写入大小与可用容量各有哪条证据？ **尚无记录**
- 代码执行到使用位置需要满足什么条件？ **尚无记录**

## 自动推断的私有输入函数候选

以下函数因多个调用点传入不同字符串而被列为弱候选；这只能说明它可能像“按字段名取值”的接口，不能证明返回值来自外部请求。全程序扫描生成的候选来自配置的 IDA profile；局部推断候选来自本轮 IDA 查询。

- `sub_10120` @ `0x10120`：24 个调用点，23 个不同字符串参数；需人工检查函数体和实际数据来源。
- `strstr` @ `0xf704`：16 个调用点，11 个不同字符串参数；需人工检查函数体和实际数据来源。
- `sub_2C40C` @ `0x2c40c`：40 个调用点，20 个不同字符串参数；需人工检查函数体和实际数据来源。
- `strcpy` @ `0xf938`：154 个调用点，74 个不同字符串参数；需人工检查函数体和实际数据来源。
- `memcpy` @ `0xee1c`：18 个调用点，16 个不同字符串参数；需人工检查函数体和实际数据来源。
- `strncpy` @ `0xf3e0`：11 个调用点，6 个不同字符串参数；需人工检查函数体和实际数据来源。
- `sub_1837C` @ `0x1837c`：8 个调用点，7 个不同字符串参数；需人工检查函数体和实际数据来源。
- `stat` @ `0xf05c`：4 个调用点，2 个不同字符串参数；需人工检查函数体和实际数据来源。
- `strcmp` @ `0xf71c`：866 个调用点，336 个不同字符串参数；需人工检查函数体和实际数据来源。
- `open` @ `0xed98`：15 个调用点，9 个不同字符串参数；需人工检查函数体和实际数据来源。
- `sub_2BE4C` @ `0x2be4c`：22 个调用点，19 个不同字符串参数；需人工检查函数体和实际数据来源。
- `sub_171EC` @ `0x171ec`：181 个调用点，180 个不同字符串参数；需人工检查函数体和实际数据来源。
- `strncmp` @ `0xef9c`：67 个调用点，58 个不同字符串参数；需人工检查函数体和实际数据来源。
- `sub_19378` @ `0x19378`：3 个调用点，2 个不同字符串参数；需人工检查函数体和实际数据来源。
- `printf` @ `0xf854`：340 个调用点，148 个不同字符串参数；需人工检查函数体和实际数据来源。
- `fprintf` @ `0xf560`：35 个调用点，18 个不同字符串参数；需人工检查函数体和实际数据来源。
- `fopen` @ `0xf2a8`：40 个调用点，29 个不同字符串参数；需人工检查函数体和实际数据来源。
- `sub_233D0` @ `0x233d0`：3 个调用点，4 个不同字符串参数；需人工检查函数体和实际数据来源。
- `sub_283E8` @ `0x283e8`：3 个调用点，4 个不同字符串参数；需人工检查函数体和实际数据来源。
- `sub_2348C` @ `0x2348c`：3 个调用点，4 个不同字符串参数；需人工检查函数体和实际数据来源。
- `sub_27D44` @ `0x27d44`：3 个调用点，3 个不同字符串参数；需人工检查函数体和实际数据来源。
- `sub_28558` @ `0x28558`：9 个调用点，6 个不同字符串参数；需人工检查函数体和实际数据来源。
- `sub_28430` @ `0x28430`：16 个调用点，8 个不同字符串参数；需人工检查函数体和实际数据来源。
- `sub_27B5C` @ `0x27b5c`：30 个调用点，5 个不同字符串参数；需人工检查函数体和实际数据来源。
- `sub_27E64` @ `0x27e64`：3 个调用点，3 个不同字符串参数；需人工检查函数体和实际数据来源。
- `sub_282BC` @ `0x282bc`：8 个调用点，8 个不同字符串参数；需人工检查函数体和实际数据来源。
- `sub_2DC74` @ `0x2dc74`：11 个调用点，3 个不同字符串参数；需人工检查函数体和实际数据来源。
- `sprintf` @ `0xf608`：11 个调用点，8 个不同字符串参数；需人工检查函数体和实际数据来源。
- `snprintf` @ `0xf0b0`：4 个调用点，4 个不同字符串参数；需人工检查函数体和实际数据来源。
- `memcmp` @ `0xf5cc`：38 个调用点，19 个不同字符串参数；需人工检查函数体和实际数据来源。
- `sub_2B950` @ `0x2b950`：18 个调用点，18 个不同字符串参数；需人工检查函数体和实际数据来源。
- `GetValue` @ `0xf5e4`：941 个调用点，245 个不同字符串参数；需人工检查函数体和实际数据来源。
- `getIfIp` @ `0xefcc`：4 个调用点，2 个不同字符串参数；需人工检查函数体和实际数据来源。
- `doSystemCmd` @ `0xf530`：17 个调用点，13 个不同字符串参数；需人工检查函数体和实际数据来源。
- `SetValue` @ `0xf650`：588 个调用点，332 个不同字符串参数；需人工检查函数体和实际数据来源。
- `sub_36CA4` @ `0x36ca4`：5 个调用点，4 个不同字符串参数；需人工检查函数体和实际数据来源。
- `GetIniFileValue` @ `0xf2f0`：15 个调用点，5 个不同字符串参数；需人工检查函数体和实际数据来源。
- `sub_3656C` @ `0x3656c`：5 个调用点，5 个不同字符串参数；需人工检查函数体和实际数据来源。
- `perror` @ `0xf500`：4 个调用点，2 个不同字符串参数；需人工检查函数体和实际数据来源。
- `strncasecmp` @ `0xf164`：4 个调用点，2 个不同字符串参数；需人工检查函数体和实际数据来源。
- `sub_3C708` @ `0x3c708`：5 个调用点，2 个不同字符串参数；需人工检查函数体和实际数据来源。
- `GetUrlValue` @ `0xf680`：6 个调用点，2 个不同字符串参数；需人工检查函数体和实际数据来源。
- `UnSetValue` @ `0xf6a4`：3 个调用点，3 个不同字符串参数；需人工检查函数体和实际数据来源。
- `sub_415D0` @ `0x415d0`：9 个调用点，7 个不同字符串参数；需人工检查函数体和实际数据来源。
- `sub_41788` @ `0x41788`：739 个调用点，394 个不同字符串参数；需人工检查函数体和实际数据来源。
- `sub_41DAC` @ `0x41dac`：52 个调用点，15 个不同字符串参数；需人工检查函数体和实际数据来源。
- `sub_4EC58` @ `0x4ec58`：6 个调用点，6 个不同字符串参数；需人工检查函数体和实际数据来源。
- `sub_4E240` @ `0x4e240`：19 个调用点，19 个不同字符串参数；需人工检查函数体和实际数据来源。
- `send_signal` @ `0xf6e0`：5 个调用点，5 个不同字符串参数；需人工检查函数体和实际数据来源。
- `sub_B6E08` @ `0xb6e08`：4 个调用点，2 个不同字符串参数；需人工检查函数体和实际数据来源。
- `get_proc_pid` @ `0xf134`：4 个调用点，2 个不同字符串参数；需人工检查函数体和实际数据来源。
- `sub_6D4A8` @ `0x6d4a8`：99 个调用点，33 个不同字符串参数；需人工检查函数体和实际数据来源。
- `bcm_nvram_set` @ `0xefa8`：27 个调用点，14 个不同字符串参数；需人工检查函数体和实际数据来源。
- `sub_67ED4` @ `0x67ed4`：12 个调用点，9 个不同字符串参数；需人工检查函数体和实际数据来源。
- `sub_80F20` @ `0x80f20`：4 个调用点，3 个不同字符串参数；需人工检查函数体和实际数据来源。
- `sub_8F234` @ `0x8f234`：50 个调用点，24 个不同字符串参数；需人工检查函数体和实际数据来源。
- `sub_8F2D0` @ `0x8f2d0`：5 个调用点，4 个不同字符串参数；需人工检查函数体和实际数据来源。
- `sub_9CA20` @ `0x9ca20`：90 个调用点，110 个不同字符串参数；需人工检查函数体和实际数据来源。
- `sub_9CD24` @ `0x9cd24`：48 个调用点，28 个不同字符串参数；需人工检查函数体和实际数据来源。
- `sub_9E384` @ `0x9e384`：20 个调用点，14 个不同字符串参数；需人工检查函数体和实际数据来源。
- `sub_9A9A4` @ `0x9a9a4`：16 个调用点，24 个不同字符串参数；需人工检查函数体和实际数据来源。
- `vos_strcmp` @ `0xeccc`：3 个调用点，3 个不同字符串参数；需人工检查函数体和实际数据来源。
- `sub_41620` @ `0x41620`：32 个调用点，8 个不同字符串参数；需人工检查函数体和实际数据来源。

## 危险函数包装候选

这些函数直接调用了已知命令执行函数，只表示可能是包装层；Mango 仍需沿参数传播追到真实危险调用，不能仅凭函数名认定漏洞。

- `sub_2E420` @ `0x2e420`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `sub_2E9EC` @ `0x2e9ec`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `sub_311C8` @ `0x311c8`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `sub_31380` @ `0x31380`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `sub_3150C` @ `0x3150c`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `sub_31AB0` @ `0x31ab0`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `sub_386E8` @ `0x386e8`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `sub_3A30C` @ `0x3a30c`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `sub_3AEF4` @ `0x3aef4`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `sub_3B598` @ `0x3b598`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `sub_3B6C8` @ `0x3b6c8`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `sub_3C708` @ `0x3c708`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `sub_3C940` @ `0x3c940`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `sub_3CB60` @ `0x3cb60`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `sub_3D8E0` @ `0x3d8e0`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `formMfgTest` @ `0x4478c`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `formWriteFacMac` @ `0x451a8`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `TendaTelnet` @ `0x4f82c`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `formQuickIndex` @ `0x4fef0`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `delay_restart_multiWAN` @ `0x502fc`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `fromSysStatusHandle` @ `0x56238`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `formGetRouterStatus` @ `0x5d7f0`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `formSetClientState` @ `0x6133c`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `formSetSpeedWan` @ `0x616ac`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `formSetQosBand` @ `0x62a84`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `form_fast_setting_pppoe_get` @ `0x66134`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `form_fast_setting_pppoe_set` @ `0x667b4`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `form_fast_setting_internet_set` @ `0x6697c`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `sub_699D4` @ `0x699d4`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `sub_6A2AC` @ `0x6a2ac`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `sub_6A318` @ `0x6a318`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `sub_6B744` @ `0x6b744`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `sub_6D344` @ `0x6d344`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `sub_6FAD8` @ `0x6fad8`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `sub_6FDF0` @ `0x6fdf0`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `formGetWanParameter` @ `0x71b00`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `formNatSet` @ `0x77390`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `fromSysToolChangePwd` @ `0x7a784`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `sub_7B8E4` @ `0x7b8e4`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `formSetAutoQosInfo` @ `0x80308`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `formWifiBasicSet` @ `0x9135c`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `sub_942A4` @ `0x942a4`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `formWifiStatisticClear` @ `0x990e4`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `formStartWifiWps` @ `0x9c464`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `fromSetWifiGusetBasic` @ `0x9f9e8`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `sub_A0D74` @ `0xa0d74`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `fromsetApModeCfg` @ `0xa0e54`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `fromSetWirelessRepeat` @ `0xa1400`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `formSetUsbPrint` @ `0xa526c`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `formSetSambaConf` @ `0xa5528`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `formsetUsbUnload` @ `0xa6890`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `sub_A7B00` @ `0xa7b00`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `sub_A7CF8` @ `0xa7cf8`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `sub_A88A4` @ `0xa88a4`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `sub_A92FC` @ `0xa92fc`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `sub_A933C` @ `0xa933c`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `formSetFirewallCfg` @ `0xac678`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `sub_AE260` @ `0xae260`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `sub_AF51C` @ `0xaf51c`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `sub_B00FC` @ `0xb00fc`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `sub_B02E8` @ `0xb02e8`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `formSetIptv` @ `0xb04d4`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `setSmartPowerManagement` @ `0xb3918`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `wan_lan_same_deal` @ `0xb6680`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `sub_B723C` @ `0xb723c`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `formAddMacfilterRule` @ `0xc36f0`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `formDelMacfilterRule` @ `0xc4d90`：调用 `doSystemCmd`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `sub_307EC` @ `0x307ec`：调用 `execve`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `sub_3D6E0` @ `0x3d6e0`：调用 `system`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `sub_A620C` @ `0xa620c`：调用 `system`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `GetProduct` @ `0x677f8`：调用 `popen`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。
- `sub_77B88` @ `0x77b88`：调用 `popen`；来源 profile：`D:\chatgpt\mango-agent\data\ac15-api-profile.json`。

## 链 0｜优先级 high（70/100）｜结论 weak

- 输入源：sub_2BA8C（external_input_candidate）
- 危险操作：strcpy @ 0x835ec
- 优先级理由：外部输入候选；存在源到危险操作的传播链；涉及内存写入操作 strcpy；模型未发现有效保护；找到入口到处理函数的注册映射；访问控制仍需单独核验

```c

```

容量与写入描述（不等同于溢出证明）：

```json
{
  "destination": {
    "name": "s"
  }
}
```

判定及缺失证据：

```json
{
  "status": "weak",
  "reason": "candidate exists but evidence is incomplete",
  "facts": {
    "input_controlled": {
      "value": "unknown",
      "citations": [],
      "missing": [
        "sub_2BA8C 的实现，无法确定其返回值是否读取自 HTTP/网络输入",
        "参数 a1 的来源，以及该路径是否存在外部网络可达的输入传递",
        "wrapper_source_unresolved"
      ]
    },
    "propagation": {
      "value": "yes",
      "citations": [
        {
          "evidence_id": "E0001",
          "statement": 21,
          "code": "src = sub_2BA8C((int)a1, (int)\"mac\", (int)&unk_EDB68)"
        },
        {
          "evidence_id": "E0001",
          "statement": 24,
          "code": "strcpy((char *)s + 2, src)"
        }
      ],
      "missing": []
    },
    "guard_effective": {
      "value": "no",
      "citations": [
        {
          "evidence_id": "E0001",
          "statement": 21,
          "code": "src = sub_2BA8C((int)a1, (int)\"mac\", (int)&unk_EDB68)"
        },
        {
          "evidence_id": "E0001",
          "statement": 24,
          "code": "strcpy((char *)s + 2, src)"
        },
        {
          "evidence_id": "E0001",
          "statement": 25,
          "code": "if ( sub_834D0(0, &v14, s) == -1 )"
        }
      ],
      "missing": []
    },
    "write_exceeds_capacity": {
      "value": "yes",
      "citations": [
        {
          "evidence_id": "E0001",
          "statement": 21,
          "code": "src = sub_2BA8C((int)a1, (int)\"mac\", (int)&unk_EDB68)"
        },
        {
          "evidence_id": "E0001",
          "statement": 22,
          "code": "s = malloc(0x254u)"
        },
        {
          "evidence_id": "E0001",
          "statement": 24,
          "code": "strcpy((char *)s + 2, src)"
        }
      ],
      "missing": [
        "缺少 sub_2BA8C 返回值 src 的长度上限或实际长度约束"
      ]
    },
    "reachable": {
      "value": "unknown",
      "citations": [],
      "missing": [
        "focused_model_error"
      ]
    }
  },
  "risk": {
    "level": "high",
    "score": 70,
    "reasons": [
      "外部输入候选",
      "存在源到危险操作的传播链",
      "涉及内存写入操作 strcpy",
      "模型未发现有效保护",
      "找到入口到处理函数的注册映射；访问控制仍需单独核验"
    ],
    "meaning": "调查优先级，不代表漏洞已确认"
  },
  "reachability_basis": "endpoint_mapping_plus_source_path",
  "guard_basis": "model",
  "unresolved": [
    "input_controlled",
    "reachable"
  ],
  "blocking_gap_reasons": [],
  "background_gap_reasons": [],
  "covered_gap_reasons": [
    "control_flow_not_proven"
  ],
  "extraction_gap_ids": [],
  "manual_verification": "pending",
  "ledger": {
    "candidate": {
      "function": null,
      "address": "0x835ec",
      "source": "sub_2BA8C",
      "sink": "strcpy",
      "path": [
        null
      ]
    },
    "evidence": [],
    "facts": {
      "input_controlled": {
        "value": "unknown",
        "citations": [],
        "missing": [
          "sub_2BA8C 的实现，无法确定其返回值是否读取自 HTTP/网络输入",
          "参数 a1 的来源，以及该路径是否存在外部网络可达的输入传递",
          "wrapper_source_unresolved"
        ]
      },
      "propagation": {
        "value": "yes",
        "citations": [
          {
            "evidence_id": "E0001",
            "statement": 21,
            "code": "src = sub_2BA8C((int)a1, (int)\"mac\", (int)&unk_EDB68)"
          },
          {
            "evidence_id": "E0001",
            "statement": 24,
            "code": "strcpy((char *)s + 2, src)"
          }
        ],
        "missing": []
      },
      "guard_effective": {
        "value": "no",
        "citations": [
          {
            "evidence_id": "E0001",
            "statement": 21,
            "code": "src = sub_2BA8C((int)a1, (int)\"mac\", (int)&unk_EDB68)"
          },
          {
            "evidence_id": "E0001",
            "statement": 24,
            "code": "strcpy((char *)s + 2, src)"
          },
          {
            "evidence_id": "E0001",
            "statement": 25,
            "code": "if ( sub_834D0(0, &v14, s) == -1 )"
          }
        ],
        "missing": []
      },
      "write_exceeds_capacity": {
        "value": "yes",
        "citations": [
          {
            "evidence_id": "E0001",
            "statement": 21,
            "code": "src = sub_2BA8C((int)a1, (int)\"mac\", (int)&unk_EDB68)"
          },
          {
            "evidence_id": "E0001",
            "statement": 22,
            "code": "s = malloc(0x254u)"
          },
          {
            "evidence_id": "E0001",
            "statement": 24,
            "code": "strcpy((char *)s + 2, src)"
          }
        ],
        "missing": [
          "缺少 sub_2BA8C 返回值 src 的长度上限或实际长度约束"
        ]
      },
      "reachable": {
        "value": "unknown",
        "citations": [],
        "missing": [
          "focused_model_error"
        ]
      },
      "_final_status": {
        "value": "weak",
        "citations": [],
        "missing": []
      }
    },
    "missing": [
      "sub_2BA8C 的实现，无法确定其返回值是否读取自 HTTP/网络输入",
      "参数 a1 的来源，以及该路径是否存在外部网络可达的输入传递",
      "wrapper_source_unresolved",
      "缺少 sub_2BA8C 返回值 src 的长度上限或实际长度约束",
      "focused_model_error"
    ],
    "tools": []
  },
  "sop": null,
  "model_consensus": {
    "samples": 1,
    "agreement": 1.0,
    "minimum_agreement": 1.0,
    "rule": "one focused question per fact"
  },
  "execution_status": "completed"
}
```

## 链 1｜优先级 未生成（?/100）｜结论 not_analyzed

- 输入源：sub_2BA8C（external_input_candidate）
- 危险操作：fprintf @ 0x835ec
- 优先级理由：没有生成评分

```c

```

容量与写入描述（不等同于溢出证明）：

```json
{}
```

判定及缺失证据：

```json
{
  "status": "not_analyzed",
  "execution_status": "not_analyzed",
  "reason": "未进入每函数 group sink 选择，未调用模型",
  "manual_verification": "pending"
}
```

## 链 2｜优先级 未生成（?/100）｜结论 contradicted

- 输入源：sub_2BA8C（external_input_candidate）
- 危险操作：memcpy @ 0x835ec
- 优先级理由：没有生成评分

```c

```

容量与写入描述（不等同于溢出证明）：

```json
{
  "destination": {
    "name": "s"
  }
}
```

判定及缺失证据：

```json
{
  "status": "contradicted",
  "execution_status": "completed",
  "reason": "rule gate: taint-in-destination",
  "manual_verification": "pending"
}
```

## 链 11｜优先级 未生成（?/100）｜结论 contradicted

- 输入源：sub_2BA8C（external_input_candidate）
- 危险操作：memcpy @ 0x835ec
- 优先级理由：没有生成评分

```c

```

容量与写入描述（不等同于溢出证明）：

```json
{
  "destination": {
    "name": "s"
  }
}
```

判定及缺失证据：

```json
{
  "status": "contradicted",
  "execution_status": "completed",
  "reason": "rule gate: taint-in-destination",
  "manual_verification": "pending"
}
```

## 链 14｜优先级 未生成（?/100）｜结论 contradicted

- 输入源：sub_2BA8C（external_input_candidate）
- 危险操作：memcpy @ 0x835ec
- 优先级理由：没有生成评分

```c

```

容量与写入描述（不等同于溢出证明）：

```json
{
  "destination": {
    "name": "s"
  }
}
```

判定及缺失证据：

```json
{
  "status": "contradicted",
  "execution_status": "completed",
  "reason": "rule gate: taint-in-destination",
  "manual_verification": "pending"
}
```

## 链 3｜优先级 未生成（?/100）｜结论 contradicted

- 输入源：sub_41CD4（controllability_unverified）
- 危险操作：memcpy @ 0x835ec
- 优先级理由：没有生成评分

```c

```

容量与写入描述（不等同于溢出证明）：

```json
{
  "destination": {
    "name": "v19"
  },
  "length_expression": "(int)v1",
  "bounded": false
}
```

判定及缺失证据：

```json
{
  "status": "contradicted",
  "execution_status": "completed",
  "reason": "rule gate: unresolved-source",
  "manual_verification": "pending"
}
```

## 链 4｜优先级 未生成（?/100）｜结论 contradicted

- 输入源：sub_41C44（controllability_unverified）
- 危险操作：memcpy @ 0x835ec
- 优先级理由：没有生成评分

```c

```

容量与写入描述（不等同于溢出证明）：

```json
{
  "destination": {
    "name": "v19"
  },
  "length_expression": "(int)v1",
  "bounded": false
}
```

判定及缺失证据：

```json
{
  "status": "contradicted",
  "execution_status": "completed",
  "reason": "rule gate: unresolved-source",
  "manual_verification": "pending"
}
```

## 链 5｜优先级 未生成（?/100）｜结论 contradicted

- 输入源：sub_41CD4（controllability_unverified）
- 危险操作：memcpy @ 0x835ec
- 优先级理由：没有生成评分

```c

```

容量与写入描述（不等同于溢出证明）：

```json
{
  "destination": {
    "name": "v19"
  },
  "length_expression": "(int)v4",
  "bounded": false
}
```

判定及缺失证据：

```json
{
  "status": "contradicted",
  "execution_status": "completed",
  "reason": "rule gate: unresolved-source",
  "manual_verification": "pending"
}
```

## 链 6｜优先级 未生成（?/100）｜结论 contradicted

- 输入源：sub_41BE4（controllability_unverified）
- 危险操作：memcpy @ 0x835ec
- 优先级理由：没有生成评分

```c

```

容量与写入描述（不等同于溢出证明）：

```json
{
  "destination": {
    "name": "v19"
  },
  "length_expression": "(int)v4",
  "bounded": false
}
```

判定及缺失证据：

```json
{
  "status": "contradicted",
  "execution_status": "completed",
  "reason": "rule gate: unresolved-source",
  "manual_verification": "pending"
}
```

## 链 7｜优先级 未生成（?/100）｜结论 contradicted

- 输入源：sub_41CD4（controllability_unverified）
- 危险操作：memcpy @ 0x835ec
- 优先级理由：没有生成评分

```c

```

容量与写入描述（不等同于溢出证明）：

```json
{
  "destination": {
    "name": "v19"
  },
  "length_expression": "(int)v5",
  "bounded": false
}
```

判定及缺失证据：

```json
{
  "status": "contradicted",
  "execution_status": "completed",
  "reason": "rule gate: unresolved-source",
  "manual_verification": "pending"
}
```

## 链 8｜优先级 未生成（?/100）｜结论 contradicted

- 输入源：sub_41C44（controllability_unverified）
- 危险操作：memcpy @ 0x835ec
- 优先级理由：没有生成评分

```c

```

容量与写入描述（不等同于溢出证明）：

```json
{
  "destination": {
    "name": "v19"
  },
  "length_expression": "(int)v5",
  "bounded": false
}
```

判定及缺失证据：

```json
{
  "status": "contradicted",
  "execution_status": "completed",
  "reason": "rule gate: unresolved-source",
  "manual_verification": "pending"
}
```

## 链 9｜优先级 未生成（?/100）｜结论 contradicted

- 输入源：sub_41CD4（controllability_unverified）
- 危险操作：memcpy @ 0x835ec
- 优先级理由：没有生成评分

```c

```

容量与写入描述（不等同于溢出证明）：

```json
{
  "destination": {
    "name": "v19"
  },
  "length_expression": "(int)v7",
  "bounded": false
}
```

判定及缺失证据：

```json
{
  "status": "contradicted",
  "execution_status": "completed",
  "reason": "rule gate: unresolved-source",
  "manual_verification": "pending"
}
```

## 链 10｜优先级 未生成（?/100）｜结论 contradicted

- 输入源：sub_41BE4（controllability_unverified）
- 危险操作：memcpy @ 0x835ec
- 优先级理由：没有生成评分

```c

```

容量与写入描述（不等同于溢出证明）：

```json
{
  "destination": {
    "name": "v19"
  },
  "length_expression": "(int)v7",
  "bounded": false
}
```

判定及缺失证据：

```json
{
  "status": "contradicted",
  "execution_status": "completed",
  "reason": "rule gate: unresolved-source",
  "manual_verification": "pending"
}
```

## 链 12｜优先级 未生成（?/100）｜结论 contradicted

- 输入源：sub_41CD4（controllability_unverified）
- 危险操作：memcpy @ 0x835ec
- 优先级理由：没有生成评分

```c

```

容量与写入描述（不等同于溢出证明）：

```json
{
  "destination": {
    "name": "v19"
  },
  "length_expression": "(int)v8",
  "bounded": false
}
```

判定及缺失证据：

```json
{
  "status": "contradicted",
  "execution_status": "completed",
  "reason": "rule gate: unresolved-source",
  "manual_verification": "pending"
}
```

## 链 13｜优先级 未生成（?/100）｜结论 contradicted

- 输入源：sub_41C44（controllability_unverified）
- 危险操作：memcpy @ 0x835ec
- 优先级理由：没有生成评分

```c

```

容量与写入描述（不等同于溢出证明）：

```json
{
  "destination": {
    "name": "v19"
  },
  "length_expression": "(int)v8",
  "bounded": false
}
```

判定及缺失证据：

```json
{
  "status": "contradicted",
  "execution_status": "completed",
  "reason": "rule gate: unresolved-source",
  "manual_verification": "pending"
}
```

## 链 15｜优先级 未生成（?/100）｜结论 contradicted

- 输入源：sub_41CD4（controllability_unverified）
- 危险操作：memcpy @ 0x835ec
- 优先级理由：没有生成评分

```c

```

容量与写入描述（不等同于溢出证明）：

```json
{
  "destination": {
    "name": "v19"
  },
  "length_expression": "(int)v9",
  "bounded": false
}
```

判定及缺失证据：

```json
{
  "status": "contradicted",
  "execution_status": "completed",
  "reason": "rule gate: unresolved-source",
  "manual_verification": "pending"
}
```

## 链 16｜优先级 未生成（?/100）｜结论 contradicted

- 输入源：sub_41C44（controllability_unverified）
- 危险操作：memcpy @ 0x835ec
- 优先级理由：没有生成评分

```c

```

容量与写入描述（不等同于溢出证明）：

```json
{
  "destination": {
    "name": "v19"
  },
  "length_expression": "(int)v9",
  "bounded": false
}
```

判定及缺失证据：

```json
{
  "status": "contradicted",
  "execution_status": "completed",
  "reason": "rule gate: unresolved-source",
  "manual_verification": "pending"
}
```

## 链 17｜优先级 未生成（?/100）｜结论 contradicted

- 输入源：sub_41CD4（controllability_unverified）
- 危险操作：memcpy @ 0x835ec
- 优先级理由：没有生成评分

```c

```

容量与写入描述（不等同于溢出证明）：

```json
{
  "destination": {
    "name": "v19"
  },
  "length_expression": "(int)v10",
  "bounded": false
}
```

判定及缺失证据：

```json
{
  "status": "contradicted",
  "execution_status": "completed",
  "reason": "rule gate: unresolved-source",
  "manual_verification": "pending"
}
```

## 链 18｜优先级 未生成（?/100）｜结论 contradicted

- 输入源：sub_41C44（controllability_unverified）
- 危险操作：memcpy @ 0x835ec
- 优先级理由：没有生成评分

```c

```

容量与写入描述（不等同于溢出证明）：

```json
{
  "destination": {
    "name": "v19"
  },
  "length_expression": "(int)v10",
  "bounded": false
}
```

判定及缺失证据：

```json
{
  "status": "contradicted",
  "execution_status": "completed",
  "reason": "rule gate: unresolved-source",
  "manual_verification": "pending"
}
```

## 链 19｜优先级 未生成（?/100）｜结论 contradicted

- 输入源：sub_41CD4（controllability_unverified）
- 危险操作：memcpy @ 0x835ec
- 优先级理由：没有生成评分

```c

```

容量与写入描述（不等同于溢出证明）：

```json
{
  "destination": {
    "name": "v19"
  },
  "length_expression": "(int)v12",
  "bounded": false
}
```

判定及缺失证据：

```json
{
  "status": "contradicted",
  "execution_status": "completed",
  "reason": "rule gate: unresolved-source",
  "manual_verification": "pending"
}
```

## 链 20｜优先级 未生成（?/100）｜结论 contradicted

- 输入源：sub_41BE4（controllability_unverified）
- 危险操作：memcpy @ 0x835ec
- 优先级理由：没有生成评分

```c

```

容量与写入描述（不等同于溢出证明）：

```json
{
  "destination": {
    "name": "v19"
  },
  "length_expression": "(int)v12",
  "bounded": false
}
```

判定及缺失证据：

```json
{
  "status": "contradicted",
  "execution_status": "completed",
  "reason": "rule gate: unresolved-source",
  "manual_verification": "pending"
}
```

## 链 21｜优先级 未生成（?/100）｜结论 contradicted

- 输入源：sub_41CD4（controllability_unverified）
- 危险操作：memcpy @ 0x835ec
- 优先级理由：没有生成评分

```c

```

容量与写入描述（不等同于溢出证明）：

```json
{
  "destination": {
    "name": "v19"
  }
}
```

判定及缺失证据：

```json
{
  "status": "contradicted",
  "execution_status": "completed",
  "reason": "rule gate: unresolved-source",
  "manual_verification": "pending"
}
```
