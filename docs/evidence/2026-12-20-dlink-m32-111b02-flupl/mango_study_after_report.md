# 三阶段静态分析

## 优先核验

本轮没有成功生成优先级；请检查模型请求是否失败或预算是否耗尽。

- 优先级分布：高 0，中 0，低 0，未生成 10。
- 候选链：10；断点：437；端点线索：0
- 复核完成 0 条（其中证据不足 0 条），预算用尽 0 条，执行失败 0 条，未复核 10 条。
- 私有函数线索：0 个输入候选，0 个危险函数包装候选（均为弱线索）
- 工具动作：24；模型请求：0
- 映射与访问条件分别记录，未执行动态验证。


## 固件适配体检

- 端点字符串：4 个；入口过滤：已跳过
- 入口策略：未判定（none）
- 诱导汇（命令执行包装）：2 个
- 来源分布：{'external_input_candidate': 10}；未知占比：0.0
- 结论：未找到足够的端点字符串：入口过滤已跳过

## 待复核清单（分诊）

- 原始链 10 条 → 唯一危险点 10 个（压缩 1.0x）
- 按“函数 + sink API”聚合为 1 个复核组；组内可展开到具体语句。
- A 必看 10；B 快看 0；C 低优先 0；D 查漏 0
- 原始链全部保留；分桶只决定人工顺序，不是漏洞结论。
- `no_xrefs` 仅表示 IDA 未见引用，不等于死代码；需端点映射确认。
- `protected` 仅表示有鉴权动作，不证明鉴权实现正确。

| 桶 | 函数 | 危险调用 | 路径数 | 可达性 | 鉴权 | 来源 |
|---|---|---|---:|---|---|---|
| A | `0x419930` @ 0x419930 | `system` | 1 | referenced | none | multipart_filename（external_input_candidate） |
| A | `0x419930` @ 0x419930 | `system` | 1 | referenced | none | multipart_filename（external_input_candidate） |
| A | `0x419930` @ 0x419930 | `system` | 1 | referenced | none | multipart_filename（external_input_candidate） |
| A | `0x419930` @ 0x419930 | `system` | 1 | referenced | none | multipart_filename（external_input_candidate） |
| A | `0x419930` @ 0x419930 | `system` | 1 | referenced | none | multipart_filename（external_input_candidate） |
| A | `0x419930` @ 0x419930 | `system` | 1 | referenced | none | multipart_filename（external_input_candidate） |
| A | `0x419930` @ 0x419930 | `system` | 1 | referenced | none | multipart_filename（external_input_candidate） |
| A | `0x419930` @ 0x419930 | `system` | 1 | referenced | none | multipart_filename（external_input_candidate） |
| A | `0x419930` @ 0x419930 | `system` | 1 | referenced | none | multipart_filename（external_input_candidate） |
| A | `0x419930` @ 0x419930 | `system` | 1 | referenced | none | multipart_filename（external_input_candidate） |


## 动态验证队列（按可利用性排序）

函数级 keep 不能直接变成 PoC；下面是最值得先验证的链。

| 链 | 源参数 | 汇 | 参数位 | 优先级 | 理由 |
|---:|---|---|---:|---:|---|
| 0 | filename | system | 5 | 6 | command-sink, named-request-parameter |

## 链级结论（全部链保留，降级不删除）

函数级结论只是这张表的汇总；每条链都带着自己的结论、理由和缺失证据。

| 链 | 来源 | 汇 | 参数位 | 结论 | 理由 | 缺失证据 |
|---:|---|---|---:|---|---|---|
| 0 | multipart_filename | system | 5 | keep | — | endpoint-unmapped |
| 1 | multipart_filename | system | 5 | keep | — | endpoint-unmapped |
| 2 | multipart_filename | system | 5 | keep | — | endpoint-unmapped |
| 3 | multipart_filename | system | 5 | keep | — | endpoint-unmapped |
| 4 | multipart_filename | system | 5 | keep | — | endpoint-unmapped |
| 5 | multipart_filename | system | 5 | keep | — | endpoint-unmapped |
| 6 | multipart_filename | system | 5 | keep | — | endpoint-unmapped |
| 7 | multipart_filename | system | 5 | keep | — | endpoint-unmapped |
| 8 | multipart_filename | system | 5 | keep | — | endpoint-unmapped |
| 9 | multipart_filename | system | 5 | keep | — | endpoint-unmapped |
## 人工证据复核

### 链 0

未请求模型复核

Model facts not requested

### 链 1

未请求模型复核

Model facts not requested

### 链 2

未请求模型复核

Model facts not requested

### 链 3

未请求模型复核

Model facts not requested

### 链 4

未请求模型复核

Model facts not requested

### 链 5

未请求模型复核

Model facts not requested

### 链 6

未请求模型复核

Model facts not requested

### 链 7

未请求模型复核

Model facts not requested

### 链 8

未请求模型复核

Model facts not requested

### 链 9

未请求模型复核

Model facts not requested

## 链 0｜优先级 未生成（?/100）｜结论 insufficient_evidence

- 输入源：multipart_filename（external_input_candidate）
- 危险操作：system @ 0x419930
- 优先级理由：没有生成评分

```c
_exec_cmd(v114, "ws-flupl/ws_flupl.c", "put_data", 647LL, "mkdir -p %s", s);
```

容量与写入描述（不等同于溢出证明）：

```json
{}
```

判定及缺失证据：

```json
{
  "status": "insufficient_evidence",
  "execution_status": "not_analyzed",
  "reason": "Model facts not requested",
  "manual_verification": "pending"
}
```

## 链 1｜优先级 未生成（?/100）｜结论 insufficient_evidence

- 输入源：multipart_filename（external_input_candidate）
- 危险操作：system @ 0x419930
- 优先级理由：没有生成评分

```c
_exec_cmd(v155, "ws-flupl/ws_flupl.c", "put_data", 659LL, "mkdir -p %s", s);
```

容量与写入描述（不等同于溢出证明）：

```json
{}
```

判定及缺失证据：

```json
{
  "status": "insufficient_evidence",
  "execution_status": "not_analyzed",
  "reason": "Model facts not requested",
  "manual_verification": "pending"
}
```

## 链 2｜优先级 未生成（?/100）｜结论 insufficient_evidence

- 输入源：multipart_filename（external_input_candidate）
- 危险操作：system @ 0x419930
- 优先级理由：没有生成评分

```c
_exec_cmd(v154, "ws-flupl/ws_flupl.c", "put_data", 665LL, "mkdir -p %s", s);
```

容量与写入描述（不等同于溢出证明）：

```json
{}
```

判定及缺失证据：

```json
{
  "status": "insufficient_evidence",
  "execution_status": "not_analyzed",
  "reason": "Model facts not requested",
  "manual_verification": "pending"
}
```

## 链 3｜优先级 未生成（?/100）｜结论 insufficient_evidence

- 输入源：multipart_filename（external_input_candidate）
- 危险操作：system @ 0x419930
- 优先级理由：没有生成评分

```c
_exec_cmd(v153, "ws-flupl/ws_flupl.c", "put_data", 671LL, "mkdir -p %s", s);
```

容量与写入描述（不等同于溢出证明）：

```json
{}
```

判定及缺失证据：

```json
{
  "status": "insufficient_evidence",
  "execution_status": "not_analyzed",
  "reason": "Model facts not requested",
  "manual_verification": "pending"
}
```

## 链 4｜优先级 未生成（?/100）｜结论 insufficient_evidence

- 输入源：multipart_filename（external_input_candidate）
- 危险操作：system @ 0x419930
- 优先级理由：没有生成评分

```c
_exec_cmd(v140, "ws-flupl/ws_flupl.c", "put_data", 815LL, "chmod 666 \"%s\"", (const char *)(a1 + 0x5D9));
```

容量与写入描述（不等同于溢出证明）：

```json
{}
```

判定及缺失证据：

```json
{
  "status": "insufficient_evidence",
  "execution_status": "not_analyzed",
  "reason": "Model facts not requested",
  "manual_verification": "pending"
}
```

## 链 5｜优先级 未生成（?/100）｜结论 insufficient_evidence

- 输入源：multipart_filename（external_input_candidate）
- 危险操作：system @ 0x419930
- 优先级理由：没有生成评分

```c
_exec_cmd(v133, "ws-flupl/ws_flupl.c", "put_data", 841LL, "chmod 666 \"%s\"", (const char *)(a1 + 0x5D9));
```

容量与写入描述（不等同于溢出证明）：

```json
{}
```

判定及缺失证据：

```json
{
  "status": "insufficient_evidence",
  "execution_status": "not_analyzed",
  "reason": "Model facts not requested",
  "manual_verification": "pending"
}
```

## 链 6｜优先级 未生成（?/100）｜结论 insufficient_evidence

- 输入源：multipart_filename（external_input_candidate）
- 危险操作：system @ 0x419930
- 优先级理由：没有生成评分

```c
_exec_cmd(v124, "ws-flupl/ws_flupl.c", "put_data", 845LL, "chmod 666 \"%s\"", (const char *)(a1 + 0x5D9));
```

容量与写入描述（不等同于溢出证明）：

```json
{}
```

判定及缺失证据：

```json
{
  "status": "insufficient_evidence",
  "execution_status": "not_analyzed",
  "reason": "Model facts not requested",
  "manual_verification": "pending"
}
```

## 链 7｜优先级 未生成（?/100）｜结论 insufficient_evidence

- 输入源：multipart_filename（external_input_candidate）
- 危险操作：system @ 0x419930
- 优先级理由：没有生成评分

```c
_exec_cmd(v129, "ws-flupl/ws_flupl.c", "put_data", 857LL, "rm -rf %s", (const char *)(a1 + 0x5D9));
```

容量与写入描述（不等同于溢出证明）：

```json
{}
```

判定及缺失证据：

```json
{
  "status": "insufficient_evidence",
  "execution_status": "not_analyzed",
  "reason": "Model facts not requested",
  "manual_verification": "pending"
}
```

## 链 8｜优先级 未生成（?/100）｜结论 insufficient_evidence

- 输入源：multipart_filename（external_input_candidate）
- 危险操作：system @ 0x419930
- 优先级理由：没有生成评分

```c
_exec_cmd(v98, "ws-flupl/ws_flupl.c", "put_data", 865LL, "chmod 666 \"%s\"", (const char *)(a1 + 0x5D9));
```

容量与写入描述（不等同于溢出证明）：

```json
{}
```

判定及缺失证据：

```json
{
  "status": "insufficient_evidence",
  "execution_status": "not_analyzed",
  "reason": "Model facts not requested",
  "manual_verification": "pending"
}
```

## 链 9｜优先级 未生成（?/100）｜结论 insufficient_evidence

- 输入源：multipart_filename（external_input_candidate）
- 危险操作：system @ 0x419930
- 优先级理由：没有生成评分

```c
_exec_cmd(v135, "ws-flupl/ws_flupl.c", "put_data", 834LL, "chmod 666 \"%s\"", (const char *)(a1 + 0x5D9));
```

容量与写入描述（不等同于溢出证明）：

```json
{}
```

判定及缺失证据：

```json
{
  "status": "insufficient_evidence",
  "execution_status": "not_analyzed",
  "reason": "Model facts not requested",
  "manual_verification": "pending"
}
```
