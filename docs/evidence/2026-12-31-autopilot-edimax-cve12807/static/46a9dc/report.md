# 三阶段静态分析

## 优先核验

> **最高优先级：链 0 — medium（45/100）**
> 静态结论：weak。优先级只表示先核查，不等于漏洞确认。
> 路径：websGetVar → strcpy（setWAN @ 0x46a9dc）
> 理由：存在源到危险操作的传播链；涉及内存写入操作 strcpy；模型未发现有效保护；找到入口到处理函数的注册映射；访问控制仍需单独核验

- 优先级分布：高 0，中 2，低 1，未生成 24。
- 候选链：27；断点：397；端点线索：109
- 复核完成 15 条（其中证据不足 0 条），预算用尽 0 条，执行失败 0 条，未复核 12 条。
- 私有函数线索：62 个输入候选，72 个危险函数包装候选（均为弱线索）
- 工具动作：24；模型请求：6
- 映射与访问条件分别记录，未执行动态验证。


## 固件适配体检

- 端点字符串：39 个；入口过滤：启用
- 入口策略：registration（medium）
- 诱导汇（命令执行包装）：95 个
- 来源分布：{'external_direct': 27}；未知占比：0.0
- 结论：正常

## 待复核清单（分诊）

- 原始链 27 条 → 唯一危险点 18 个（压缩 1.5x）
- 按“函数 + sink API”聚合为 5 个复核组；组内可展开到具体语句。
- A 必看 0；B 快看 0；C 低优先 18；D 查漏 0
- 原始链全部保留；分桶只决定人工顺序，不是漏洞结论。
- `no_xrefs` 仅表示 IDA 未见引用，不等于死代码；需端点映射确认。
- `protected` 仅表示有鉴权动作，不证明鉴权实现正确。

| 桶 | 函数 | 危险调用 | 路径数 | 可达性 | 鉴权 | 来源 |
|---|---|---|---:|---|---|---|
| C | `0x46a9dc` @ 0x46a9dc | `memcpy` | 2 | mapped（(registered handler)） | none | websGetVar（external_direct） |
| C | `0x46a9dc` @ 0x46a9dc | `strcpy` | 2 | mapped（(registered handler)） | none | websGetVar（external_direct） |
| C | `0x46a9dc` @ 0x46a9dc | `strcpy` | 2 | mapped（(registered handler)） | none | websGetVar（external_direct） |
| C | `0x46a9dc` @ 0x46a9dc | `strcpy` | 2 | mapped（(registered handler)） | none | websGetVar（external_direct） |
| C | `0x46a9dc` @ 0x46a9dc | `strcpy` | 2 | mapped（(registered handler)） | none | websGetVar（external_direct） |
| C | `0x46a9dc` @ 0x46a9dc | `strcpy` | 2 | mapped（(registered handler)） | none | websGetVar（external_direct） |
| C | `0x46a9dc` @ 0x46a9dc | `strcpy` | 2 | mapped（(registered handler)） | none | websGetVar（external_direct） |
| C | `0x46a9dc` @ 0x46a9dc | `strcpy` | 2 | mapped（(registered handler)） | none | websGetVar（external_direct） |
| C | `0x46a9dc` @ 0x46a9dc | `strcpy` | 2 | mapped（(registered handler)） | none | websGetVar（external_direct） |
| C | `0x46a9dc` @ 0x46a9dc | `strcpy` | 1 | mapped（(registered handler)） | none | websGetVar（external_direct） |
| C | `0x46a9dc` @ 0x46a9dc | `strcpy` | 1 | mapped（(registered handler)） | none | websGetVar（external_direct） |
| C | `0x46a9dc` @ 0x46a9dc | `sprintf` | 1 | mapped（(registered handler)） | none | websGetVar（external_direct） |
| C | `0x46a9dc` @ 0x46a9dc | `system` | 1 | mapped（(registered handler)） | none | websGetVar（external_direct） |
| C | `0x46a9dc` @ 0x46a9dc | `sprintf` | 1 | mapped（(registered handler)） | none | websGetVar（external_direct） |
| C | `0x46a9dc` @ 0x46a9dc | `strcpy` | 1 | mapped（(registered handler)） | none | websGetVar（external_direct） |
| C | `0x46a9dc` @ 0x46a9dc | `strcpy` | 1 | mapped（(registered handler)） | none | websGetVar（external_direct） |
| C | `0x46a9dc` @ 0x46a9dc | `strcpy` | 1 | mapped（(registered handler)） | none | websGetVar（external_direct） |
| C | `0x46a9dc` @ 0x46a9dc | `printf` | 1 | mapped（(registered handler)） | none | websGetVar（external_direct） |


## 动态验证队列（按可利用性排序）

函数级 keep 不能直接变成 PoC；下面是最值得先验证的链。

| 链 | 源参数 | 汇 | 参数位 | 优先级 | 理由 |
|---:|---|---|---:|---:|---|
| 3 | pppUserName | strcpy | 1 | 8 | copy-sink, named-request-parameter, small-destination |
| 5 | pppUserName | system | 0 | 8 | command-sink, named-request-parameter, small-destination |

## 链级结论（全部链保留，降级不删除）

函数级结论只是这张表的汇总；每条链都带着自己的结论、理由和缺失证据。

| 链 | 来源 | 汇 | 参数位 | 结论 | 理由 | 缺失证据 |
|---:|---|---|---:|---|---|---|
| 0 | websGetVar | strcpy | 1 | keep | — | destination-capacity-unknown |
| 1 | websGetVar | memcpy | 0 | refuted | rule gate: taint-in-destination | destination-capacity-unknown |
| 2 | websGetVar | memcpy | 1 | keep | — | destination-capacity-unknown |
| 3 | websGetVar | strcpy | 1 | keep | — | no-guard-evidence |
| 4 | websGetVar | sprintf | 2 | keep | — | — |
| 5 | websGetVar | system | 0 | keep | — | — |
| 6 | websGetVar | strcpy | 0 | refuted | rule gate: taint-in-destination | — |
| 7 | websGetVar | strcpy | 1 | keep | — | no-guard-evidence |
| 8 | websGetVar | sprintf | 0 | refuted | rule gate: taint-in-destination | — |
| 9 | websGetVar | strcpy | 1 | keep | — | no-guard-evidence |
| 10 | websGetVar | strcpy | 0 | refuted | rule gate: taint-in-destination | — |
| 11 | websGetVar | strcpy | 0 | refuted | rule gate: taint-in-destination | — |
| 12 | websGetVar | strcpy | 1 | keep | — | no-guard-evidence |
| 13 | websGetVar | strcpy | 0 | refuted | rule gate: taint-in-destination | — |
| 14 | websGetVar | strcpy | 1 | keep | — | no-guard-evidence |
| 15 | websGetVar | strcpy | 0 | refuted | rule gate: taint-in-destination | — |
| 16 | websGetVar | strcpy | 1 | keep | — | no-guard-evidence |
| 17 | websGetVar | strcpy | 1 | keep | — | no-guard-evidence |
| 18 | websGetVar | strcpy | 0 | refuted | rule gate: taint-in-destination | — |
| 19 | websGetVar | strcpy | 1 | keep | — | no-guard-evidence |
| 20 | websGetVar | strcpy | 0 | refuted | rule gate: taint-in-destination | — |
| 21 | websGetVar | strcpy | 1 | keep | — | no-guard-evidence |
| 22 | websGetVar | strcpy | 0 | refuted | rule gate: taint-in-destination | — |
| 23 | websGetVar | strcpy | 1 | keep | — | no-guard-evidence |
| 24 | websGetVar | strcpy | 0 | refuted | rule gate: taint-in-destination | — |
| 25 | websGetVar | strcpy | 1 | keep | — | no-guard-evidence |
| 26 | websGetVar | printf | 1 | refuted | rule gate: numeric-narrowed-source | — |
## 人工证据复核

### 链 0

- 现有证据能否确认输入由谁控制？ **模型记录为是**
  - 证据 E0001，语句 78
    > // [sp+1F4h] [-4h] BYREF
    >                
    >                  Var = websGetVar(a1, (int)"wanMode", (int)"")
  - 证据 E0001，语句 84
    > v7 = websGetVar(a1, (int)"pppUserName", (int)"")
  - 证据 E0001，语句 85
    > strcpy(v74, v7)
- 各处引用是否描述同一个数据值及其后续变化？ **模型记录为是**
  - 证据 E0001，语句 84
    > v7 = websGetVar(a1, (int)"pppUserName", (int)"")
  - 证据 E0001，语句 85
    > strcpy(v74, v7)
- 检查约束的是同一个值吗？它会影响后续操作吗？ **模型记录为否**
  - 证据 E0001，语句 78
    > // [sp+1F4h] [-4h] BYREF
    >                
    >                  Var = websGetVar(a1, (int)"wanMode", (int)"")
  - 证据 E0001，语句 79
    > v78 = atoi(Var)
  - 证据 E0001，语句 83
    > if ( v78 == 2 )
  - 证据 E0001，语句 84
    > v7 = websGetVar(a1, (int)"pppUserName", (int)"")
  - 证据 E0001，语句 85
    > strcpy(v74, v7)
- 写入大小与可用容量各有哪条证据？ **模型记录为是**
  - 证据 E0001，语句 71
    > // [sp+18h] [-1E0h] BYREF
    >                  char v74[128]
  - 证据 E0001，语句 84
    > v7 = websGetVar(a1, (int)"pppUserName", (int)"")
  - 证据 E0001，语句 85
    > strcpy(v74, v7)
- 代码执行到使用位置需要满足什么条件？ **证据不足**
  - 证据 E0001，语句 0
    > int Var

### 链 1

- 现有证据能否确认输入由谁控制？ **尚无记录**
- 各处引用是否描述同一个数据值及其后续变化？ **尚无记录**
- 检查约束的是同一个值吗？它会影响后续操作吗？ **尚无记录**
- 写入大小与可用容量各有哪条证据？ **尚无记录**
- 代码执行到使用位置需要满足什么条件？ **尚无记录**

### 链 2

未请求模型复核

未进入每函数 group sink 选择，未调用模型

### 链 3

未请求模型复核

未进入每函数 group sink 选择，未调用模型

### 链 4

- 现有证据能否确认输入由谁控制？ **模型记录为是**
  - 证据 E0001，语句 84
    > v7 = websGetVar(a1, (int)"pppUserName", (int)"")
  - 证据 E0001，语句 93
    > sprintf(v75, "echo %s > /tmp/UserName", v74)
- 各处引用是否描述同一个数据值及其后续变化？ **证据不足**
- 检查约束的是同一个值吗？它会影响后续操作吗？ **证据不足**
- 写入大小与可用容量各有哪条证据？ **证据不足**
- 代码执行到使用位置需要满足什么条件？ **证据不足**

### 链 5

- 现有证据能否确认输入由谁控制？ **证据不足**
- 各处引用是否描述同一个数据值及其后续变化？ **证据不足**
- 检查约束的是同一个值吗？它会影响后续操作吗？ **证据不足**
- 现有证据能说明这次调用的实际用途吗？ **证据不足**
- 代码执行到使用位置需要满足什么条件？ **证据不足**
- 报告记录的证据缺口　alias_or_memory_access_unresolved

### 链 6

- 现有证据能否确认输入由谁控制？ **尚无记录**
- 各处引用是否描述同一个数据值及其后续变化？ **尚无记录**
- 检查约束的是同一个值吗？它会影响后续操作吗？ **尚无记录**
- 写入大小与可用容量各有哪条证据？ **尚无记录**
- 代码执行到使用位置需要满足什么条件？ **尚无记录**

### 链 7

未请求模型复核

未进入每函数 group sink 选择，未调用模型

### 链 8

- 现有证据能否确认输入由谁控制？ **尚无记录**
- 各处引用是否描述同一个数据值及其后续变化？ **尚无记录**
- 检查约束的是同一个值吗？它会影响后续操作吗？ **尚无记录**
- 写入大小与可用容量各有哪条证据？ **尚无记录**
- 代码执行到使用位置需要满足什么条件？ **尚无记录**

### 链 9

未请求模型复核

未进入每函数 group sink 选择，未调用模型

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

未请求模型复核

未进入每函数 group sink 选择，未调用模型

### 链 13

- 现有证据能否确认输入由谁控制？ **尚无记录**
- 各处引用是否描述同一个数据值及其后续变化？ **尚无记录**
- 检查约束的是同一个值吗？它会影响后续操作吗？ **尚无记录**
- 写入大小与可用容量各有哪条证据？ **尚无记录**
- 代码执行到使用位置需要满足什么条件？ **尚无记录**

### 链 14

未请求模型复核

未进入每函数 group sink 选择，未调用模型

### 链 15

- 现有证据能否确认输入由谁控制？ **尚无记录**
- 各处引用是否描述同一个数据值及其后续变化？ **尚无记录**
- 检查约束的是同一个值吗？它会影响后续操作吗？ **尚无记录**
- 写入大小与可用容量各有哪条证据？ **尚无记录**
- 代码执行到使用位置需要满足什么条件？ **尚无记录**

### 链 16

未请求模型复核

未进入每函数 group sink 选择，未调用模型

### 链 17

未请求模型复核

未进入每函数 group sink 选择，未调用模型

### 链 18

- 现有证据能否确认输入由谁控制？ **尚无记录**
- 各处引用是否描述同一个数据值及其后续变化？ **尚无记录**
- 检查约束的是同一个值吗？它会影响后续操作吗？ **尚无记录**
- 写入大小与可用容量各有哪条证据？ **尚无记录**
- 代码执行到使用位置需要满足什么条件？ **尚无记录**

### 链 19

未请求模型复核

未进入每函数 group sink 选择，未调用模型

### 链 20

- 现有证据能否确认输入由谁控制？ **尚无记录**
- 各处引用是否描述同一个数据值及其后续变化？ **尚无记录**
- 检查约束的是同一个值吗？它会影响后续操作吗？ **尚无记录**
- 写入大小与可用容量各有哪条证据？ **尚无记录**
- 代码执行到使用位置需要满足什么条件？ **尚无记录**

### 链 21

未请求模型复核

未进入每函数 group sink 选择，未调用模型

### 链 22

- 现有证据能否确认输入由谁控制？ **尚无记录**
- 各处引用是否描述同一个数据值及其后续变化？ **尚无记录**
- 检查约束的是同一个值吗？它会影响后续操作吗？ **尚无记录**
- 写入大小与可用容量各有哪条证据？ **尚无记录**
- 代码执行到使用位置需要满足什么条件？ **尚无记录**

### 链 23

未请求模型复核

未进入每函数 group sink 选择，未调用模型

### 链 24

- 现有证据能否确认输入由谁控制？ **尚无记录**
- 各处引用是否描述同一个数据值及其后续变化？ **尚无记录**
- 检查约束的是同一个值吗？它会影响后续操作吗？ **尚无记录**
- 写入大小与可用容量各有哪条证据？ **尚无记录**
- 代码执行到使用位置需要满足什么条件？ **尚无记录**

### 链 25

未请求模型复核

未进入每函数 group sink 选择，未调用模型

### 链 26

- 现有证据能否确认输入由谁控制？ **尚无记录**
- 各处引用是否描述同一个数据值及其后续变化？ **尚无记录**
- 检查约束的是同一个值吗？它会影响后续操作吗？ **尚无记录**
- 现有证据能说明这次调用的实际用途吗？ **尚无记录**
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

## 链 0｜优先级 medium（45/100）｜结论 weak

- 输入源：websGetVar（external_direct）
- 危险操作：strcpy @ 0x46a9dc
- 优先级理由：存在源到危险操作的传播链；涉及内存写入操作 strcpy；模型未发现有效保护；找到入口到处理函数的注册映射；访问控制仍需单独核验

```c

```

容量与写入描述（不等同于溢出证明）：

```json
{
  "destination": {
    "name": "v59"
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
      "value": "yes",
      "citations": [
        {
          "evidence_id": "E0001",
          "statement": 78,
          "code": "// [sp+1F4h] [-4h] BYREF\n               \n                 Var = websGetVar(a1, (int)\"wanMode\", (int)\"\")"
        },
        {
          "evidence_id": "E0001",
          "statement": 84,
          "code": "v7 = websGetVar(a1, (int)\"pppUserName\", (int)\"\")"
        },
        {
          "evidence_id": "E0001",
          "statement": 85,
          "code": "strcpy(v74, v7)"
        }
      ],
      "missing": []
    },
    "propagation": {
      "value": "yes",
      "citations": [
        {
          "evidence_id": "E0001",
          "statement": 84,
          "code": "v7 = websGetVar(a1, (int)\"pppUserName\", (int)\"\")"
        },
        {
          "evidence_id": "E0001",
          "statement": 85,
          "code": "strcpy(v74, v7)"
        }
      ],
      "missing": []
    },
    "guard_effective": {
      "value": "no",
      "citations": [
        {
          "evidence_id": "E0001",
          "statement": 78,
          "code": "// [sp+1F4h] [-4h] BYREF\n               \n                 Var = websGetVar(a1, (int)\"wanMode\", (int)\"\")"
        },
        {
          "evidence_id": "E0001",
          "statement": 79,
          "code": "v78 = atoi(Var)"
        },
        {
          "evidence_id": "E0001",
          "statement": 83,
          "code": "if ( v78 == 2 )"
        },
        {
          "evidence_id": "E0001",
          "statement": 84,
          "code": "v7 = websGetVar(a1, (int)\"pppUserName\", (int)\"\")"
        },
        {
          "evidence_id": "E0001",
          "statement": 85,
          "code": "strcpy(v74, v7)"
        }
      ],
      "missing": []
    },
    "write_exceeds_capacity": {
      "value": "yes",
      "citations": [
        {
          "evidence_id": "E0001",
          "statement": 71,
          "code": "// [sp+18h] [-1E0h] BYREF\n                 char v74[128]"
        },
        {
          "evidence_id": "E0001",
          "statement": 84,
          "code": "v7 = websGetVar(a1, (int)\"pppUserName\", (int)\"\")"
        },
        {
          "evidence_id": "E0001",
          "statement": 85,
          "code": "strcpy(v74, v7)"
        }
      ],
      "missing": []
    },
    "reachable": {
      "value": "unknown",
      "citations": [
        {
          "evidence_id": "E0001",
          "statement": 0,
          "code": "int Var"
        }
      ],
      "missing": [
        "缺少将当前 handler 绑定到具体端点/入口的路由或注册证据；仅列出候选端点，不能证明该 handler 可达。"
      ]
    }
  },
  "risk": {
    "level": "medium",
    "score": 45,
    "reasons": [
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
      "address": "0x46a9dc",
      "source": "websGetVar",
      "sink": "strcpy",
      "path": [
        null,
        null,
        null,
        null
      ]
    },
    "evidence": [],
    "facts": {
      "input_controlled": {
        "value": "yes",
        "citations": [
          {
            "evidence_id": "E0001",
            "statement": 78,
            "code": "// [sp+1F4h] [-4h] BYREF\n               \n                 Var = websGetVar(a1, (int)\"wanMode\", (int)\"\")"
          },
          {
            "evidence_id": "E0001",
            "statement": 84,
            "code": "v7 = websGetVar(a1, (int)\"pppUserName\", (int)\"\")"
          },
          {
            "evidence_id": "E0001",
            "statement": 85,
            "code": "strcpy(v74, v7)"
          }
        ],
        "missing": []
      },
      "propagation": {
        "value": "yes",
        "citations": [
          {
            "evidence_id": "E0001",
            "statement": 84,
            "code": "v7 = websGetVar(a1, (int)\"pppUserName\", (int)\"\")"
          },
          {
            "evidence_id": "E0001",
            "statement": 85,
            "code": "strcpy(v74, v7)"
          }
        ],
        "missing": []
      },
      "guard_effective": {
        "value": "no",
        "citations": [
          {
            "evidence_id": "E0001",
            "statement": 78,
            "code": "// [sp+1F4h] [-4h] BYREF\n               \n                 Var = websGetVar(a1, (int)\"wanMode\", (int)\"\")"
          },
          {
            "evidence_id": "E0001",
            "statement": 79,
            "code": "v78 = atoi(Var)"
          },
          {
            "evidence_id": "E0001",
            "statement": 83,
            "code": "if ( v78 == 2 )"
          },
          {
            "evidence_id": "E0001",
            "statement": 84,
            "code": "v7 = websGetVar(a1, (int)\"pppUserName\", (int)\"\")"
          },
          {
            "evidence_id": "E0001",
            "statement": 85,
            "code": "strcpy(v74, v7)"
          }
        ],
        "missing": []
      },
      "write_exceeds_capacity": {
        "value": "yes",
        "citations": [
          {
            "evidence_id": "E0001",
            "statement": 71,
            "code": "// [sp+18h] [-1E0h] BYREF\n                 char v74[128]"
          },
          {
            "evidence_id": "E0001",
            "statement": 84,
            "code": "v7 = websGetVar(a1, (int)\"pppUserName\", (int)\"\")"
          },
          {
            "evidence_id": "E0001",
            "statement": 85,
            "code": "strcpy(v74, v7)"
          }
        ],
        "missing": []
      },
      "reachable": {
        "value": "unknown",
        "citations": [
          {
            "evidence_id": "E0001",
            "statement": 0,
            "code": "int Var"
          }
        ],
        "missing": [
          "缺少将当前 handler 绑定到具体端点/入口的路由或注册证据；仅列出候选端点，不能证明该 handler 可达。"
        ]
      },
      "_final_status": {
        "value": "weak",
        "citations": [],
        "missing": []
      }
    },
    "missing": [
      "缺少将当前 handler 绑定到具体端点/入口的路由或注册证据；仅列出候选端点，不能证明该 handler 可达。"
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

## 链 3｜优先级 未生成（?/100）｜结论 not_analyzed

- 输入源：websGetVar（external_direct）
- 危险操作：strcpy @ 0x46a9dc
- 优先级理由：没有生成评分

```c

```

容量与写入描述（不等同于溢出证明）：

```json
{
  "destination": {
    "name": "v74",
    "capacity_bytes": 128,
    "capacity_status": "local_array",
    "storage": "stack"
  }
}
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

## 链 4｜优先级 medium（40/100）｜结论 weak

- 输入源：websGetVar（external_direct）
- 危险操作：sprintf @ 0x46a9dc
- 优先级理由：存在源到危险操作的传播链；涉及内存写入操作 sprintf；找到入口到处理函数的注册映射；访问控制仍需单独核验

```c

```

容量与写入描述（不等同于溢出证明）：

```json
{
  "destination": {
    "name": "v75",
    "capacity_bytes": 200,
    "capacity_status": "local_array",
    "storage": "stack"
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
      "value": "yes",
      "citations": [
        {
          "evidence_id": "E0001",
          "statement": 84,
          "code": "v7 = websGetVar(a1, (int)\"pppUserName\", (int)\"\")"
        },
        {
          "evidence_id": "E0001",
          "statement": 93,
          "code": "sprintf(v75, \"echo %s > /tmp/UserName\", v74)"
        }
      ],
      "missing": []
    },
    "propagation": {
      "value": "unknown",
      "citations": [],
      "missing": [
        "model_budget_exhausted"
      ]
    },
    "guard_effective": {
      "value": "unknown",
      "citations": [],
      "missing": [
        "model_budget_exhausted"
      ]
    },
    "write_exceeds_capacity": {
      "value": "unknown",
      "citations": [],
      "missing": [
        "model_budget_exhausted"
      ]
    },
    "reachable": {
      "value": "unknown",
      "citations": [],
      "missing": [
        "model_budget_exhausted"
      ]
    }
  },
  "risk": {
    "level": "medium",
    "score": 40,
    "reasons": [
      "存在源到危险操作的传播链",
      "涉及内存写入操作 sprintf",
      "找到入口到处理函数的注册映射；访问控制仍需单独核验"
    ],
    "meaning": "调查优先级，不代表漏洞已确认"
  },
  "reachability_basis": "endpoint_mapping_plus_source_path",
  "guard_basis": "no_guard_evidence_policy",
  "unresolved": [
    "propagation",
    "guard_effective",
    "write_exceeds_capacity",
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
      "address": "0x46a9dc",
      "source": "websGetVar",
      "sink": "sprintf",
      "path": [
        null,
        null
      ]
    },
    "evidence": [],
    "facts": {
      "input_controlled": {
        "value": "yes",
        "citations": [
          {
            "evidence_id": "E0001",
            "statement": 84,
            "code": "v7 = websGetVar(a1, (int)\"pppUserName\", (int)\"\")"
          },
          {
            "evidence_id": "E0001",
            "statement": 93,
            "code": "sprintf(v75, \"echo %s > /tmp/UserName\", v74)"
          }
        ],
        "missing": []
      },
      "propagation": {
        "value": "unknown",
        "citations": [],
        "missing": [
          "model_budget_exhausted"
        ]
      },
      "guard_effective": {
        "value": "unknown",
        "citations": [],
        "missing": [
          "model_budget_exhausted"
        ]
      },
      "write_exceeds_capacity": {
        "value": "unknown",
        "citations": [],
        "missing": [
          "model_budget_exhausted"
        ]
      },
      "reachable": {
        "value": "unknown",
        "citations": [],
        "missing": [
          "model_budget_exhausted"
        ]
      },
      "_final_status": {
        "value": "weak",
        "citations": [],
        "missing": []
      }
    },
    "missing": [
      "model_budget_exhausted"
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

## 链 5｜优先级 low（30/100）｜结论 weak

- 输入源：websGetVar（external_direct）
- 危险操作：system @ 0x46a9dc
- 优先级理由：存在源到危险操作的传播链；找到入口到处理函数的注册映射；访问控制仍需单独核验

```c

```

容量与写入描述（不等同于溢出证明）：

```json
{
  "destination": {
    "name": "v75",
    "capacity_bytes": 200,
    "capacity_status": "local_array",
    "storage": "stack"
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
        "model_budget_exhausted"
      ]
    },
    "propagation": {
      "value": "unknown",
      "citations": [],
      "missing": [
        "model_budget_exhausted"
      ]
    },
    "guard_effective": {
      "value": "unknown",
      "citations": [],
      "missing": [
        "model_budget_exhausted"
      ]
    },
    "shell_execution": {
      "value": "unknown",
      "citations": [],
      "missing": [
        "model_budget_exhausted"
      ]
    },
    "reachable": {
      "value": "unknown",
      "citations": [],
      "missing": [
        "model_budget_exhausted"
      ]
    }
  },
  "risk": {
    "level": "low",
    "score": 30,
    "reasons": [
      "存在源到危险操作的传播链",
      "找到入口到处理函数的注册映射；访问控制仍需单独核验"
    ],
    "meaning": "调查优先级，不代表漏洞已确认"
  },
  "reachability_basis": "endpoint_mapping_plus_source_path",
  "guard_basis": "no_guard_evidence_policy",
  "unresolved": [
    "input_controlled",
    "propagation",
    "guard_effective",
    "shell_execution",
    "reachable"
  ],
  "blocking_gap_reasons": [
    "alias_or_memory_access_unresolved"
  ],
  "background_gap_reasons": [
    "external_function_skipped"
  ],
  "covered_gap_reasons": [
    "control_flow_not_proven"
  ],
  "extraction_gap_ids": [
    "G0263"
  ],
  "manual_verification": "pending",
  "ledger": {
    "candidate": {
      "function": null,
      "address": "0x46a9dc",
      "source": "websGetVar",
      "sink": "system",
      "path": [
        null,
        null,
        null
      ]
    },
    "evidence": [],
    "facts": {
      "input_controlled": {
        "value": "unknown",
        "citations": [],
        "missing": [
          "model_budget_exhausted"
        ]
      },
      "propagation": {
        "value": "unknown",
        "citations": [],
        "missing": [
          "model_budget_exhausted"
        ]
      },
      "guard_effective": {
        "value": "unknown",
        "citations": [],
        "missing": [
          "model_budget_exhausted"
        ]
      },
      "shell_execution": {
        "value": "unknown",
        "citations": [],
        "missing": [
          "model_budget_exhausted"
        ]
      },
      "reachable": {
        "value": "unknown",
        "citations": [],
        "missing": [
          "model_budget_exhausted"
        ]
      },
      "_final_status": {
        "value": "weak",
        "citations": [],
        "missing": []
      }
    },
    "missing": [
      "model_budget_exhausted"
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

## 链 6｜优先级 未生成（?/100）｜结论 contradicted

- 输入源：websGetVar（external_direct）
- 危险操作：strcpy @ 0x46a9dc
- 优先级理由：没有生成评分

```c

```

容量与写入描述（不等同于溢出证明）：

```json
{
  "destination": {
    "name": "v74",
    "capacity_bytes": 128,
    "capacity_status": "local_array",
    "storage": "stack"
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

## 链 7｜优先级 未生成（?/100）｜结论 not_analyzed

- 输入源：websGetVar（external_direct）
- 危险操作：strcpy @ 0x46a9dc
- 优先级理由：没有生成评分

```c

```

容量与写入描述（不等同于溢出证明）：

```json
{
  "destination": {
    "name": "v74",
    "capacity_bytes": 128,
    "capacity_status": "local_array",
    "storage": "stack"
  }
}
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

## 链 8｜优先级 未生成（?/100）｜结论 contradicted

- 输入源：websGetVar（external_direct）
- 危险操作：sprintf @ 0x46a9dc
- 优先级理由：没有生成评分

```c

```

容量与写入描述（不等同于溢出证明）：

```json
{
  "destination": {
    "name": "v75",
    "capacity_bytes": 200,
    "capacity_status": "local_array",
    "storage": "stack"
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

## 链 9｜优先级 未生成（?/100）｜结论 not_analyzed

- 输入源：websGetVar（external_direct）
- 危险操作：strcpy @ 0x46a9dc
- 优先级理由：没有生成评分

```c

```

容量与写入描述（不等同于溢出证明）：

```json
{
  "destination": {
    "name": "v73",
    "capacity_bytes": 128,
    "capacity_status": "local_array",
    "storage": "stack"
  }
}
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

## 链 10｜优先级 未生成（?/100）｜结论 contradicted

- 输入源：websGetVar（external_direct）
- 危险操作：strcpy @ 0x46a9dc
- 优先级理由：没有生成评分

```c

```

容量与写入描述（不等同于溢出证明）：

```json
{
  "destination": {
    "name": "v73",
    "capacity_bytes": 128,
    "capacity_status": "local_array",
    "storage": "stack"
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

- 输入源：websGetVar（external_direct）
- 危险操作：strcpy @ 0x46a9dc
- 优先级理由：没有生成评分

```c

```

容量与写入描述（不等同于溢出证明）：

```json
{
  "destination": {
    "name": "v73",
    "capacity_bytes": 128,
    "capacity_status": "local_array",
    "storage": "stack"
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

## 链 12｜优先级 未生成（?/100）｜结论 not_analyzed

- 输入源：websGetVar（external_direct）
- 危险操作：strcpy @ 0x46a9dc
- 优先级理由：没有生成评分

```c

```

容量与写入描述（不等同于溢出证明）：

```json
{
  "destination": {
    "name": "v73",
    "capacity_bytes": 128,
    "capacity_status": "local_array",
    "storage": "stack"
  }
}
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

## 链 13｜优先级 未生成（?/100）｜结论 contradicted

- 输入源：websGetVar（external_direct）
- 危险操作：strcpy @ 0x46a9dc
- 优先级理由：没有生成评分

```c

```

容量与写入描述（不等同于溢出证明）：

```json
{
  "destination": {
    "name": "v73",
    "capacity_bytes": 128,
    "capacity_status": "local_array",
    "storage": "stack"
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

## 链 14｜优先级 未生成（?/100）｜结论 not_analyzed

- 输入源：websGetVar（external_direct）
- 危险操作：strcpy @ 0x46a9dc
- 优先级理由：没有生成评分

```c

```

容量与写入描述（不等同于溢出证明）：

```json
{
  "destination": {
    "name": "v73",
    "capacity_bytes": 128,
    "capacity_status": "local_array",
    "storage": "stack"
  }
}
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

## 链 15｜优先级 未生成（?/100）｜结论 contradicted

- 输入源：websGetVar（external_direct）
- 危险操作：strcpy @ 0x46a9dc
- 优先级理由：没有生成评分

```c

```

容量与写入描述（不等同于溢出证明）：

```json
{
  "destination": {
    "name": "v74",
    "capacity_bytes": 128,
    "capacity_status": "local_array",
    "storage": "stack"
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

## 链 16｜优先级 未生成（?/100）｜结论 not_analyzed

- 输入源：websGetVar（external_direct）
- 危险操作：strcpy @ 0x46a9dc
- 优先级理由：没有生成评分

```c

```

容量与写入描述（不等同于溢出证明）：

```json
{
  "destination": {
    "name": "v74",
    "capacity_bytes": 128,
    "capacity_status": "local_array",
    "storage": "stack"
  }
}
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

## 链 17｜优先级 未生成（?/100）｜结论 not_analyzed

- 输入源：websGetVar（external_direct）
- 危险操作：strcpy @ 0x46a9dc
- 优先级理由：没有生成评分

```c

```

容量与写入描述（不等同于溢出证明）：

```json
{
  "destination": {
    "name": "v73",
    "capacity_bytes": 128,
    "capacity_status": "local_array",
    "storage": "stack"
  }
}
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

## 链 18｜优先级 未生成（?/100）｜结论 contradicted

- 输入源：websGetVar（external_direct）
- 危险操作：strcpy @ 0x46a9dc
- 优先级理由：没有生成评分

```c

```

容量与写入描述（不等同于溢出证明）：

```json
{
  "destination": {
    "name": "v73",
    "capacity_bytes": 128,
    "capacity_status": "local_array",
    "storage": "stack"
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

## 链 19｜优先级 未生成（?/100）｜结论 not_analyzed

- 输入源：websGetVar（external_direct）
- 危险操作：strcpy @ 0x46a9dc
- 优先级理由：没有生成评分

```c

```

容量与写入描述（不等同于溢出证明）：

```json
{
  "destination": {
    "name": "v73",
    "capacity_bytes": 128,
    "capacity_status": "local_array",
    "storage": "stack"
  }
}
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

## 链 20｜优先级 未生成（?/100）｜结论 contradicted

- 输入源：websGetVar（external_direct）
- 危险操作：strcpy @ 0x46a9dc
- 优先级理由：没有生成评分

```c

```

容量与写入描述（不等同于溢出证明）：

```json
{
  "destination": {
    "name": "v73",
    "capacity_bytes": 128,
    "capacity_status": "local_array",
    "storage": "stack"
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

## 链 21｜优先级 未生成（?/100）｜结论 not_analyzed

- 输入源：websGetVar（external_direct）
- 危险操作：strcpy @ 0x46a9dc
- 优先级理由：没有生成评分

```c

```

容量与写入描述（不等同于溢出证明）：

```json
{
  "destination": {
    "name": "v73",
    "capacity_bytes": 128,
    "capacity_status": "local_array",
    "storage": "stack"
  }
}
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

## 链 22｜优先级 未生成（?/100）｜结论 contradicted

- 输入源：websGetVar（external_direct）
- 危险操作：strcpy @ 0x46a9dc
- 优先级理由：没有生成评分

```c

```

容量与写入描述（不等同于溢出证明）：

```json
{
  "destination": {
    "name": "v73",
    "capacity_bytes": 128,
    "capacity_status": "local_array",
    "storage": "stack"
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

## 链 23｜优先级 未生成（?/100）｜结论 not_analyzed

- 输入源：websGetVar（external_direct）
- 危险操作：strcpy @ 0x46a9dc
- 优先级理由：没有生成评分

```c

```

容量与写入描述（不等同于溢出证明）：

```json
{
  "destination": {
    "name": "v73",
    "capacity_bytes": 128,
    "capacity_status": "local_array",
    "storage": "stack"
  }
}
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

## 链 24｜优先级 未生成（?/100）｜结论 contradicted

- 输入源：websGetVar（external_direct）
- 危险操作：strcpy @ 0x46a9dc
- 优先级理由：没有生成评分

```c

```

容量与写入描述（不等同于溢出证明）：

```json
{
  "destination": {
    "name": "v73",
    "capacity_bytes": 128,
    "capacity_status": "local_array",
    "storage": "stack"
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

## 链 25｜优先级 未生成（?/100）｜结论 not_analyzed

- 输入源：websGetVar（external_direct）
- 危险操作：strcpy @ 0x46a9dc
- 优先级理由：没有生成评分

```c

```

容量与写入描述（不等同于溢出证明）：

```json
{
  "destination": {
    "name": "v73",
    "capacity_bytes": 128,
    "capacity_status": "local_array",
    "storage": "stack"
  }
}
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

## 链 26｜优先级 未生成（?/100）｜结论 contradicted

- 输入源：websGetVar（external_direct）
- 危险操作：printf @ 0x46a9dc
- 优先级理由：没有生成评分

```c

```

容量与写入描述（不等同于溢出证明）：

```json
{
  "destination": {
    "name": "test"
  }
}
```

判定及缺失证据：

```json
{
  "status": "contradicted",
  "execution_status": "completed",
  "reason": "rule gate: numeric-narrowed-source",
  "manual_verification": "pending"
}
```

## 链 1｜优先级 未生成（?/100）｜结论 contradicted

- 输入源：websGetVar（external_direct）
- 危险操作：memcpy @ 0x46a9dc
- 优先级理由：没有生成评分

```c

```

容量与写入描述（不等同于溢出证明）：

```json
{
  "destination": {
    "name": "v59"
  },
  "length_expression": "v75",
  "bounded": false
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

## 链 2｜优先级 未生成（?/100）｜结论 not_analyzed

- 输入源：websGetVar（external_direct）
- 危险操作：memcpy @ 0x46a9dc
- 优先级理由：没有生成评分

```c

```

容量与写入描述（不等同于溢出证明）：

```json
{
  "destination": {
    "name": "v59"
  },
  "length_expression": "v75",
  "bounded": false
}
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
