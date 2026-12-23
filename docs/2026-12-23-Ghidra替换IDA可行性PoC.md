# 用 Ghidra 替换 IDA：可行性 PoC（2026-12-23）

> 本文的 “gh” 指 **Ghidra / Ghidra headless**（不是 GitHub CLI `gh`）。
> 结论：**可以替换，不是 drop-in；项目已有 Ghidra 12.2、Ghidra 脚本与 EvidencePack 后端，
> 已做 PoC 验证 Ghidra 能分析 rebuild4 且地址/函数名与 truth 一致；还差 EvidencePack exporter
> 和链引擎适配。**

---

## 1. 现有基础

```text
Ghidra 12.2：D:\chatgpt\fwmap\fwmap-main\tools\ghidra_12.2_PUBLIC
              support\analyzeHeadless.bat 存在
Java：D:\bin\java.exe（OpenJDK 25.0.5；Ghidra 12.2 可运行）
现有 Ghidra 入口/脚本：
  surface_scan/ghidra.py             ghidra_home() + collect() 调用 analyzeHeadless
  surface_scan/ghidra_scripts/
    DecompileFuncs.java              按地址批量反编译（输出 C 文本 + 函数头/地址）
    ExtractHandlers.java             注册表/比较链提取 HTTP handler
    FunctionFlows.java               导出函数内 SSA p-code
  experiments/fwmap_reference/m3_engine.py  已有 Ghidra 驱动的 M3 数据流实现
  agent.py: EvidencePackBackend       支持 ida_backend=evidence_pack 的离线证据包，
                                      注释明确“可由 headless IDA/Ghidra exporter 生成”
```

## 2. PoC 结果（已验证）

用 `surface_scan.ghidra.collect` 启动 `analyzeHeadless` 导入
`D:\chatgpt\cross-fw\tenda-ac18\httpd-rebuild.bin`（sha addecb1e...），
再用 `DecompileFuncs.java` 反编译两个 truth 函数：

```text
Ghidra 输出：
  ===== addWifiMacFilter @ 000955ec =====
  ===== fromAdvSetLanip @ 00053014 =====
  SUMMARY decompiled=2
```

对照 `bench/accuracy-truth35-rebuild4-20261223.json`：

```text
addWifiMacFilter  → 0x955ec   ✓ 名称/地址一致
fromAdvSetLanip   → 0x53014   ✓ 名称/地址一致
```

→ **Ghidra 的默认地址基址与当前 IDA truth 地址一致**（至少这两个；还需做全 35 个 name→addr 校验）。
反编译输出已保存：`experiments/ghidra-poc-decompile.txt`（47KB；Ghidra 函数名/变量名与 IDA 不同，
如 `FUN_...`、`iVar1`、`acStack_...`，但语义可用）。临时 Ghidra project/scratch 已删除（约 43MB）。

## 3. 为什么不能只改一个配置

当前 agent 工具链不是只调一个反编译器，而是：

```text
candidate_queue / entry_role / classify_source / extract_chains (statement 引擎) 
  + EvidencePack 中预生成的 responses
  + 严格 gate / 证据引用 / 链 schema
```

需要补的适配：

```text
1. Ghidra EvidencePack exporter（新脚本）：
   - get_metadata：path/sha256/base/size 等（满足 check_identity）
   - list_functions / list_strings / list_strings_filter
   - get_function_by_name / get_function_by_address
   - decompile_function / decompile
   - get_decompiler_info（statement_taint 需要 lines=[{text:...}]）
   - get_xrefs_to / get_callers / get_callees
   - read_memory_bytes（entry_chain/strings 可能用到）
2. 链引擎适配：
   - 当前 config chain_engine=statement（statement_taint 主要吃 decompile 文本 +
     decompiler_info.lines；不依赖 IDA ctree def_use 事件，较适合 Ghidra 文本）；
   - ctree_taint 需要 IDA ctree/def_use 事件，Ghidra 不直接给；应继续用 statement
     或改用已有 experiments/fwmap_reference/m3_engine.py 的 Ghidra M3 链；
   - Ghidra 输出变量命名/类型与 IDA 不同，statement 的正则（CAPACITY 等）需要实测/微调。
3. entry_role/classify_source 依赖 decompile/xrefs/functions/strings/read_memory；
   需要确认 Ghidra 提供的数据形状能被 entry_chain/source_catalog 消费。
4. candidate_queue（盲测）可用 Ghidra 的 functions/xrefs 重实现，或先做 seeded 证据包；
   盲测 126/333 个函数需要批量导出，Ghidra CPU 时间会更长（无 IDA/API 费用）。
```

## 4. 建议的 PoC-2（下一步，不动 API/IDA）

```text
1) 写 tools/export_ghidra_pack.py：调用 Ghidra headless 脚本导出 pack JSON；
2) 先针对 1 个 seed（addWifiMacFilter 0x955ec）生成最小 pack；
3) config.ghidra-pack.json：ida_backend=evidence_pack + ida_pack_path + chain_engine=statement；
4) 用 mock API（tools/mock_openai_server.py）跑 1 个 seed 的 cloud-agent：
     - mock 请求 extract_chains / entry_role / classify_source
     - 看三个本地工具是否成功、链数/证据结构是否合理（mock 只验证管道，不算准确率）；
5) 成功后再扩到 seeded 35（或 AC20 truth19），再考虑 blind。
```

## 5. 当前限制

```text
- 还没写 Ghidra EvidencePack exporter（本文只验证 Ghidra 能导入/反编译/地址对齐）。
- 还没有用 Ghidra 数据跑过 statement_taint/entry_role/classify_source 的端到端行为。
- 地址对齐只验证了 2 个 rebuild4 函数；AC20 truth19 的 Ghidra 地址对齐尚未验证。
- 盲测的 candidate_queue/entry_role 大规模采集仍待 exporter 完成后做。
- 仍无 DeepSeek API 余额；本 PoC 不调用 API。
```

## 6. 结论

```text
可以：Ghidra 已有 + analyzeHeadless 能在 rebuild4 上工作 + 地址/函数名与 truth 对齐；
      项目还有 EvidencePack 后端和 Ghidra M3 参考实现，路线可行。
不是直接替换：需要写 Ghidra evidence-pack exporter + 适配 statement 链引擎/entry_role。
下一步：做 1 个 seed 的 Ghidra evidence pack + mock 端到端 PoC（无需 IDA/API）。
```
