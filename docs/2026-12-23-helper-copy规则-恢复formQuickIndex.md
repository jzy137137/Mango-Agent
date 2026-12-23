# 工具层修复：无界字节复制 helper 规则 → 恢复 formQuickIndex（2026-12-23）

长线目标阶段 1：针对 hard miss 补强链/helper 归因。

## 1. 问题

`formQuickIndex`（truth，CVE-2024-2808）此前 Ghidra/IDA 两轮都因 `extract_chains=0` 无法 supported：

```text
handler 读取 PPPOEPassword（FUN_0002ba8c / sub_2BA8C request_getter）
→ 传给 FUN_0004f87c(local_1c, auStack_6c[72])
→ helper 是逐字节复制循环，直到 NUL，没有任何长度限制
→ statement_taint 只识别 strcpy/sprintf 等命名 sink，不识别这个“循环拷贝”，所以 chain=0
```

## 2. 改动

新增 `helper_copy_rule.py`，并接入 `agent_layer/analysis_tools.py` 的 `_extract_chains`：
当 `statement`/`auto` 链为空时，调用该规则（不改已有非空链，保守）。

规则（无 truth、无目标名）：

```text
1) handler 中存在 x = <request_api>/<classify=request_getter 的 helper>(...)
2) handler 把 x 传入一个 helper（FUN_xxx / sub_xxx）
3) 该 helper 的 decompile body 匹配：
   for (; *src != '\0'; src = src + 1) { ... *dst = *src; dst = dst + 1; }
   且没有 strlen/sizeof/长度上限
4) 另一个调用参数是栈/局部 buffer（auStack_/acStack_/local_/buf/s/v...）
→ 生成 chain：
   source.kind=external_input_candidate
   sink.api=unbounded_copy, helper=<helper>, sink_category=bof,
   chain_engine=helper_copy_rule
```

`_extract_chains` 的 `source_classes` 会经 `source_catalog` 识别 `FUN_0002ba8c` → request_getter；
strict supported guard 对 chain 的要求与原链一致（handler + chain + request evidence）。

测试：`test_helper_copy_rule.py`（3 tests：无界复制命中、有限循环不命中、无请求源不命中）。
全量：**566 tests OK**。

## 3. 离线验证（Ghidra 后端）

```text
truth35 有链：34/35 → 35/35（仅新增 formQuickIndex；其余 34 个 statement 链不变）
negatives5 有链：0（仍全部 0）
blind 125 handler：只有 formQuickIndex 新增 chain_engine=helper_copy_rule；
  其他 124 个候选无新增 helper_copy 链（无新增 FP 来源）
formQuickIndex 新链：
  source=FUN_0002ba8c, source_param=PPPOEPassword, kind=external_input_candidate
  sink=unbounded_copy, helper=FUN_0004f87c, via=auStack_6c, sink_category=bof
  source_classes={'FUN_0002ba8c': 'request_getter'}
```

## 4. DeepSeek 真实 pilot（Ghidra）

### 4.1 Seeded formQuickIndex（balanced）

`bench/ghidra-helpercopy-pilot-20261223.json`

```text
completed / review supported / truth supported = True
2 rounds；7 tool calls；2 model requests；13,428 tokens；9.4s
→ 修复前：prefiltered（无链，不能 supported）；修复后：supported
```

### 4.2 Blind formQuickIndex（fast；blind candidate 任务）

`bench/accuracy-blind-ranked-ghidra-helpercopy-pilot-20261223.json`

```text
completed / review supported / truth supported = True
3 rounds；9 tool calls；3 model requests；20,417 tokens；9.2s
```

### 4.3 Rule-mock 回归（无 API）

`bench/accuracy-blind-ranked-ghidra-rule-helpercopy-20261223.json`

```text
prefiltered 72；API(mock) 53；truth 35/35（CVE 43/43）；non-truth supported 18；
precision 35/53 = 66.04%；negative hits 0/4
（修复前：truth 34/35、CVE 42/43、non-truth 18、API 52、prefiltered 73）
→ 新增的 formQuickIndex 是 truth；non-truth 18 不变，无新增 FP。
```

## 5. 合并结果（旧完整记录 + 变更 case 的 pilot）

由于 helper rule 只改变 `formQuickIndex` 一个候选（其余 truth/negative/blind 候选链均不变），
可用旧记录 + 变更 case 的 pilot 合并；**没有重跑整批（省 API）**，合并口径需注明。

### Seeded（baseline 32/35 + formQuickIndex pilot）

```text
TP 33/35 = 94.29%；FP 0/5；precision 1.0；evidence 33/33
miss：formSetSafeWanWebMan、fromWizardHandle（均 insufficient）
API cases 35（prefiltered 5 个 negatives）；requests 118；tokens 1,182,459；wall 396.3s
```

### Blind（旧 baseline + formQuickIndex pilot + accurate retry fromSetRouteStatic）

```text
baseline + formQuickIndex：truth 33/35；non-truth 6；supported 39；precision 33/39=84.62%
+ accurate retry fromSetRouteStatic（非盲，1 case）：truth 34/35 = 97.14%；
  CVE 42/43 = 97.67%；supported 40（34 truth+6 non）；precision 34/40 = 85.00%；
  negatives 0/4；API cases 53+1=54（prefiltered 72）
实测新增 pilot 成本：13,428 + 20,417 + 44,943（retry 已有）= 78,788 tokens
→ 剩余唯一 miss：formSetSafeWanWebMan
```

## 6. formSetSafeWanWebMan 的 truth 复核（重要）

NVD CVE-2025-5849 的描述是：`formSetSafeWanWebMan` 的 `remoteIp` 导致 stack-based buffer overflow
（web 查询 CVE-2025-5849 的公开描述；本地 truth 来源 NVD）。但 Ghidra 反编译显示：

```text
formSetSafeWanWebMan:
  remoteIp = FUN_0002ba8c(param_1,"remoteIp",...)
  SetValue("wans.wanwebip", remoteIp)
  FUN_000b6c60(remoteIp, "255.255.255.255", 4)
FUN_000b6c60 → initIpAddrInfo(remoteIp, "255.255.255.255", 4, auStack_39c[916])
initIpAddrInfo:
  strncpy(param_4 + param_3*0x98 + 10, remoteIp, 0x1f);   // 有界 31 字节
  strcpy(param_4 + param_3*0x26 + 0x14, "255.255.255.255"); // 常量 mask
  getEachIP(...): sscanf("%[^.].%[^.].%[^.].%s", ...)  // remoteIp 已被截到 ≤31；写入 916 字节栈缓冲范围内
  getIPType(...): 用常量 "255.255.255.255" 做 sscanf，无界格式但输入常量
```

IDA R0/R1 与 Ghidra 的模型都判 insufficient；IDA 的 induced `strcpy` 与 Ghidra 的 induced
`doSystemCmd` 都被模型认定为误报。**我们无法在 rebuild4 中确认 remoteIp 的无界栈写；**
可能是 NVD 描述对应原版/不同 build，或真实链在 SetValue/CommitCfm 内部（当前引擎未建模）。
→ 建议将该 truth 标记为“需人工核验/NVD 适用性存疑”，**不要把“支持它”当作工具目标**；
当前把它保留为真实 miss（而不是靠规则强行 supported），是更诚实的口径。

## 7. 结论

```text
✓ 工具层新增无界字节复制 helper 规则（generic、无 truth、fail-safe：仅当 statement 链为空）；
✓ formQuickIndex 从“0 链 prefiltered”恢复为 supported（seeded & blind pilot 都 supported）；
✓ seeded 33/35（94.29%，FP0/5，precision1.0）；blind 34/35（97.14%，CVE 97.67%，precision85.00%，
  negatives0/4；其中 1 个 fromSetRouteStatic 是非盲 accurate retry，需标注）；
✓ 剩余唯一 blind miss：formSetSafeWanWebMan（truth/CVE-2025-5849 与本 binary 代码不完全对应，需人工核验）；
✓ 566 tests OK；记录/代码已提交。
```

记录：

```text
helper_copy_rule.py
agent_layer/analysis_tools.py（接入）
test_helper_copy_rule.py
bench/ghidra-helpercopy-pilot-20261223.json
bench/accuracy-blind-ranked-ghidra-helpercopy-pilot-20261223.json
bench/accuracy-blind-ranked-ghidra-rule-helpercopy-20261223.json
docs/2026-12-23-helper-copy规则-恢复formQuickIndex.md
```
