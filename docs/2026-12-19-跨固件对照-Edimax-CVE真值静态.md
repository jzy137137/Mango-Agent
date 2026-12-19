# 新固件 CVE 真值静态测试：Edimax CVE-2026-10127

日期：2026-12-19。目的：不是看 AC15/AC20 的旧结果，而是在 fwmap 对照的新固件
上，给一个公开 CVE 真值函数地址，看本仓库自己的静态规则线是否能产出 keep /
dynamic_queue。这是**给定 truth 地址的静态链提取/判定测试**，不是无地址全量发现。

## 测试对象

- 固件：Edimax BR-6478AC V2 v1.23（官方 `BR6478ACV2_v1.23.zip`）
- 程序：`bin/webs`，mipsel，909,296 字节，SHA-256
  `8dccd5230765576d34a3b79fcf2d5955e732892a78b3e016c4f4ca79c3a09958`
- 公开 CVE：**CVE-2026-10127**
- 函数：`formStaDrvSetup @ 0x4914e8`
- 命令（address 是给定的 truth 地址；模型关闭）：

```bash
python -X utf8 agent.py study D:\chatgpt\cross-fw\edimax\webs \
  --address 0x4914e8 --run-dir runs/edimax-cve-truth-20261219/CVE-2026-10127-formStaDrvSetup \
  --depth 3 --max-tools 48 --max-questions 8
```

## 结果

- `function = formStaDrvSetup`，`address = 0x4914e8`
- **decision = keep**
- 29 条链：**keep_count = 7**，demoted 22，review 0，unresolved 0
- **dynamic_queue = 2**
  - `rootAPmac -> sprintf`（chain_index 21）
  - `stadrv_band -> system`（chain_index 19）
- tool_calls 48；规则 summary 说“29 条链、支持0、反证0、不足29”（模型没调用，
  keep 是规则分级结果，不代表模型已复核）

因此，**在一个新固件上，给定 CVE 对应函数，本仓库静态规则线确实能提取出
source→sink 链并把函数判为 keep，同时产出两条 dynamic_queue**。它证明的是
“给定正确 CVE 函数后的静态链提取/分级能力”在这一例成立；不是说它从二进制
自动发现了这个 CVE 函数，也不是说跨所有固件都行。

证据：
[summary.json](evidence/2026-12-19-edimax-cve-truth-static/summary.json)、
[完整 Study report](evidence/2026-12-19-edimax-cve-truth-static/edimax_formStaDrvSetup_CVE-2026-10127_study_report.json)。

## 候选发现层：这个 truth 函数确实在候选池里

随后对同一 `webs` 运行 `agent.py batch --collect-only` 检查候选发现阶段：

- `--focus overflow`：119 个候选，含 `C0101 formStaDrvSetup @0x4914e8`，14 个
  `sprintf` 危险引用
- `--focus cmdi`：94 个候选，含 `C0071 formStaDrvSetup @0x4914e8`，14 个
  `system` 危险引用

所以这一步的答案是：**如果全量 batch 确实处理到 `formStaDrvSetup`，它会被
候选收集发现；而前面已证明，同一地址进 Study 后能到 keep 和 dynamic_queue。**
仍未做的是把 119/94 个候选全部交给 Study/动态验证（预算与耗时未跑），
因此还不能保证全量批处理一定会顺序处理到它或中途不被预算截断。
证据：
[candidate_discovery_hit.json](evidence/2026-12-19-edimax-cve-truth-static/candidate_discovery_hit.json)。
