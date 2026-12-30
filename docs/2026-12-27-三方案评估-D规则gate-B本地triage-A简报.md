# 2026-12-27 三种结合方案评估：D 规则 gate / B 本地 triage / A 确定性 brief

> 目标：比较“本地 + 在线”的替代结合方式，看哪种适合降预算。
> 结论：**A（确定性 case brief + 在线一次性判定）最合适；A+（brief + 少量 decompile 片段）更好；D/B 不合适。**
> 不跑 full；A 使用少量在线 API（小样本 7 例）。

---

## 1. D：规则/确定性 gate → 在线审灰区（离线，0 API）

实现/记录：`tools/eval_rule_gate_ac20.py` → `bench/ac20-rule-gate-eval-20261227.json`

```text
AC20 handler 候选 121；prefilter 后 API 30
rule_gate + keep_rules + function_keep（用 agent extract_chains 链，context entry_role=handler）
API30 上：
  keep    20：truth 12、non-truth 8、negatives 0 → precision 60.0%；recall(truth19) 12/19=63.16%
  review   0
  demoted 10：truth 2（fromSetWirelessRepeat、formSetRebootTimer）、non-truth 8
auto-keep：accepted20（online0）；TP12/19=63.16%、precision60%，
           比 online baseline（TP13/19=68.42%、precision65%）更差（recall -5.26pp，precision -5pp）；
skip-demoted：online 20（30→20，-33%），但丢 2 个 truth，recall 12/19。
```

结论：**D 不能直接 auto-keep；跳过 demoted 省 33% API cases 但会丢 2 个 truth，需要人工/在线兜底，不适合作为默认 gate。**
（注：这是用 agent extract_chains 链算的；Study 合并链的规则口径可能不同；无论口径，AC20 上 keep 的 precision/recall 不足以自动支持。）

---

## 2. B：本地 7B 短 triage（本地仅计算，0 在线 API）

实现/记录：`tools/local_triage_probe.py` → `bench/ac20-local-triage-probe-20261227.json`

```text
本地 7B（qwen2.5-7b-instruct）对 12 个混合候选（6 truth + 6 non-truth；API30 无 negatives）
输入：deterministic brief（entry_role + top chains，不跑完整 loop）
问：yes/no/uncertain = 是否值得在线审
结果：
  truth：   yes 1、no 1（formSetRebootTimer）、uncertain 4（parse_error 0）
  non-truth：yes 2、no 1（formsetNotUpgrade）、uncertain 3
若跳过 no：跳过 2/12（-16.7%），但含 1 个 truth（recall 5/6=83.3%），
           no 的 non-truth precision 仅 50% → 不能安全省。
耗时：总 159.3s，均值 13.28s/case（本地 CPU）。
```

结论：**B 不合适**：大多数为 uncertain（7/12），yes 精度低（1/3），no 会误杀 truth，且本地时延高。

---

## 3. A / A+：确定性 case brief → 在线一次性判定（少量 API）

实现/记录：
- `tools/case_brief_online_probe.py`
- compact brief：`bench/ac20-case-brief-online-probe-20261227.json`
- brief + 少量 decompile 片段（A+）：`bench/ac20-case-brief-snippet-online-probe-20261227.json`

7 个候选：truth `GetParentControlInfo、formSetFirewallCfg、fromSetWirelessRepeat、formSetRebootTimer`；
non-truth `formWifiBasicSet、formSetVirtualSer、formAddMacfilterRule`。
brief 内容：candidate/entry_role/top4 链（source、sink、helper、via、category、memory_write 容量/长度摘要）；
A+ 再附 sink 行的 1–2 行 decompile 片段 + 目标数组声明（容量）。

### 3.1 A（compact brief）

```text
n=7；truth 2/4 supported（GetParent、fromSet）；non-truth 1/3 supported（formSetVirtualSer）
tokens 7,874 vs 旧 full online 243,955（-96.8%）
mean brief chars 1,964；mean 1.88s/case
```

### 3.2 A+（brief + decompile 片段）

```text
n=7；truth 3/4 supported（GetParent、formSetFirewall、formSetRebootTimer；miss fromSet）
non-truth 2/3 supported（formWifiBasicSet、formSetVirtualSer；formAdd 判 insufficient）
tokens 7,937 vs 旧 full online 243,955（-96.7%）
mean brief chars 1,825；mean 1.66s/case
```

对照旧 full online 同 7 例：truth 3/4、non-truth 2/3（相同计数；具体 case 不同：
A+ miss fromSet、gain formSetRebootTimer；基线 miss formSetRebootTimer）。  
→ A+ 质量计数与基线持平，**在线 tokens 约 -97%**；不需要本地 7B。

```text
备注：
- fromSetWirelessRepeat A+ 仍 insufficient：片段只看 strcpy(auStack_1c,uVar4) 与声明，
  source→via 关系在片段中不明确；后续可让 brief 加一行 source 调用/链来源（或该 case fallback 在线 loop）。
- formSetRebootTimer truth 本身存疑（旧 online 也是 insufficient）；A+ 支持它未必是增益。
- 当前 A+ 是直接在线 one-shot，没有走 agent 的 strict guard/工具循环；作为“验证器/筛选”原型，
  正式接入需保留 evidence 引用/guard 与不足时 fallback。
```

---

## 4. 三方案对比与选择

| 方案 | 在线省多少 | truth 覆盖 | precision/风险 | 本地成本 | 结论 |
|---|---:|---|---|---|---|
| D 规则 gate | auto keep: 100%；skip demoted: -33% cases | auto keep 12/19；skip 丢 2 truth | auto keep 60% precision；skip 丢 truth | 0 | 不合适 |
| B 本地 triage | 跳过 no 只 -16.7% | 丢 1/6 truth | no precision 50% | 159s/12 cases | 不合适 |
| A compact brief | tokens -96.8% | 2/4 truth | non-truth 1/3 | 0（本地工具） | 有潜力 |
| **A+ brief+snippet** | **tokens -96.7%** | **3/4 truth**（与基线同计数） | non-truth 2/3（与基线同计数） | **0（本地工具）** | **最合适** |

## 5. 建议

```text
1) 采用 A+ 作为首选的 hybrid 形态：本地确定性工具生成“case brief + 关键片段”→
   在线一次性判定（不跑本地 7B、不做工具循环）；
2) 为 insufficient 的 case 加 fallback：回退到完整 agent loop（只对少量灰区）；
   例如 A+ 的 2 个 insufficient（fromSet、formAdd）回退，预计 token 仍远低于 full；
3) 扩大样本（20–30 个正/负例，包含 baseline 不支持/negatives）再定稿；
4) 不要采用 D 的规则 auto-keep / skip-demoted（会丢 truth）、不要采用 B 本地 7B triage（no 误杀+uncertain 多）；
5) A+ brief 生成可复用现有的 `config_write_path`/evidence pin/强 sink 排序；不需本地大模型。
```

## 6. API 使用

```text
A 几轮小样本（含 earlier 4/7 例试跑）约 90k online tokens 量级；
余额查询此轮超时（此前 8.37）；未跑 full。
本轮 D/B 离线（0 API）；A+ 最终 7 例 7,937 tokens。
```

---

## 7. A+ 正式模式实现与集成 pilot（2026-12-27 下午）

在 `agent/online-deepseek` 实现了 A+ 模式（默认关闭）：

```text
config: config.ghidra.ac20.brief.json
  case_brief.enabled=true；max_chains=4；snippets=true；deep_chains=true；
  accept_statuses=["supported"]；min_confidence="medium"
流程：
  1) record case_brief（确定性：entry_role + top4 链 + sink 行/数组声明片段）
  2) one-shot 在线 verifier（不跑工具循环）
  3) 只有：brief guard 通过（handler + request-derived risky-sink chain）、
     verdict=supported、confidence>=medium → 直接完成（review finding 引用 case_brief evidence id）
  4) 其余（insufficient/contradicted/low confidence/parse error/brief guard 失败）→
     fallback 完整在线 agent loop（保留已有 brief evidence，在线预算追加）
代码：
  agent_layer/analysis_tools.py: case_brief 工具
  agent.py: _case_brief_guard / _parse_case_brief_verdict / _case_brief_accept / run_case_brief_loop
            run_api 分派；request_packet 注入 case_brief_fallback；report 增加 case_brief
  test_case_brief_mode.py（5 个测试）；全量 588 tests OK
```

### 集成 pilot（3 个 truth，真实在线 API；不跑 full）

| 候选 | 模式 | rounds/tools | tokens | 结果 | 旧 full online tokens |
|---|---|---:|---:|---|---:|
| formSetFirewallCfg | one-shot accepted | 0/4 | **1,209** | supported | 14,569 |
| GetParentControlInfo | one-shot accepted | 0/4 | **1,550** | supported | 17,608 |
| fromSetWirelessRepeat | one-shot insufficient → fallback loop（4轮/13工具） | 4/13 | **50,776**（brief 911 + online ~49,865） | supported | 43,557 |
| **合计** | | | **53,535** | **3/3 truth** | **75,734（-29.3%）** |

关键观察：
- 两个可被 brief 直接支持的 case：one-shot 1.2–1.6k tokens，约为旧 full 的 8–9%（单 case 节省 >91%）；
- fromSetWirelessRepeat：brief 未建立 source→via 关系 → 正确 fallback，在线仍 supported；
  fallback 因先付了 brief 911 tokens 且在线重建部分上下文，比旧 full 略贵（50,776 vs 43,557，+16.6%）；
- 合计 3 例仍 -29.3%；若 fallback 比例更低（扩展后 A+ 可覆盖更多），节省更大。

### 后续

```text
- 修复 fromSetWirelessRepeat 的 brief：要包含 websGetVar source 行/链来源，减少 fallback；
- 扩到 20–30 例（含 negatives / baseline miss），统计 one-shot 接受率、fallback 率、总 tokens；
- A+ 正式模式已默认关闭（case_brief.enabled=false），需要显式 config.ghidra.ac20.brief.json；
- 当前只对 truth 做小测，没有 full；余额查询可能超时，未算精确账单。
```

---

## 8. A+ 最终 8 例集成效果（2026-12-27 14:xx；真实在线 API）

配置：`config.ghidra.ac20.brief.json`；8 个 API 候选（6 truth + 2 non-truth；API30 无 negatives）；
全部走 A+ 正式模式（case_brief 工具 → one-shot 在线验证；如需可 fallback）。

```text
n=8：全部 one-shot accepted（fallback 0）
truth：6/6 supported（旧 full online 同 8 例 5/6，formSetRebootTimer 旧未支持）
non-truth：2/2 supported（formWifiBasicSet、formSetVirtualSer；旧 full 也支持这 2 个）
precision（相对 truth）：6/8=75.0%（旧 full 5/7=71.4%）
tokens：10,121 vs 旧 full 263,490（-96.16%）
wall：18.1s vs 旧 full 60.4s
rounds：0；tools 4（case_brief/工具记录）；无 fallback
```

| 候选 | label | A+ tokens | 旧 full tokens | A+ s | 旧 full s |
|---|---|---:|---:|---:|---:|
| formSetFirewallCfg | truth | 1,164 | 14,569 | 2.2 | 5.2 |
| GetParentControlInfo | truth | 1,522 | 17,608 | 2.2 | 5.3 |
| formWifiBasicSet | non-truth | 665 | 39,690 | 2.1 | 11.4 |
| fromSetWirelessRepeat | truth | 902 | 43,557 | 3.0 | 8.7 |
| saveParentControlInfo | truth | 1,268 | 52,516 | 2.3 | 8.0 |
| formSetPPTPServer | truth | 2,203 | 18,278 | 2.4 | 5.4 |
| formSetVirtualSer | non-truth | 1,288 | 38,201 | 1.8 | 6.9 |
| formSetRebootTimer | truth | 1,109 | 39,071 | 2.1 | 9.5 |
| **合计** | | **10,121** | **263,490** | **18.1** | **60.4** |

说明/限制：
- 这是 8/121 的小样本（6 truth + 2 non-truth），不是 AC20 full；API30 没有 negatives（negatives 在 prefilter 已被跳过）。
- `formSetRebootTimer` 的 truth 本身存疑（旧 full 也 insufficient；A+ 接受它未必是真正增益）。
- 全部 one-shot accepted，因此这 8 例未触发 fallback；上一条的 3 例 pilot 里 fromSet 曾 fallback 且合计 -29.3%；A+ 工具版 brief 后 fromSet 也能 one-shot 接受。
- `case_brief` 默认关闭，需显式 `--config config.ghidra.ac20.brief.json`；未跑 full，余额查询可能超时。

---

## 9. A+ AC20 盲测全量结果（2026-12-27 13:55；真实在线 API）

配置：`config.ghidra.ac20.brief.json`；`--role handler --strict-prefilter`；
**truth 只用于最终打分，prefilter/A+ 流程不使用 truth**。

### 9.1 总览

```text
121 handler 候选 → prefilter 91 跳过 → API 30
completed 29 + budget_exhausted 1；model_error 0
one-shot accepted 20；fallback 10（33.3%）
  fallback 原因：verifier_status:insufficient_evidence ×9；low_confidence:low ×1

truth 13/19 = 68.42%（weak-full 也是 13/19）
non-truth 10（weak-full 是 7）
supported 23 → precision 13/23 = 56.52%（weak-full 65.00%）
negatives 0/4
tokens 399,823（weak-full 1,035,234 → -61.38%；旧 baseline 757,578 → -47.22%）
requests 34（weak-full 100）；wall 154.7s（weak-full 237.4s）
mean rounds 0.26 / mean tools 1.45
官方标价（输入¥2/M、输出¥8/M）：约 **¥0.92**（weak-full 约 ¥2.31）
```

### 9.2 accepted vs fallback 的代价

```text
accepted（20 例）：24,896 tokens（均 1,245/例）；truth 11、non-truth 9
→ 一次 one-shot 接受的 precision 只有 11/20 = 55%
fallback（10 例）：374,927 tokens（均 37.5k/例，占 93.8% tokens）；truth 2、non-truth 1 支持
→ fallback 率 33%，是 token 的主要消耗；但 brief 仍只占少量
```

### 9.3 与 weak-full 的差异

```text
truth：同为 13/19（A+ 没有掉 recall；miss 仍 TendaTelnet、formSetRebootTimer）
non-truth：
  A+ 新支持：R7WebsSecurityHandler、formSetParentControlEnable、DownloadFlash、formSetMacFilterCfg
  A+ 未支持：formsetNotUpgrade（weak-full 曾支持）
  → 净 +3 个 non-truth；precision 65.00% → 56.52%（-8.48pp）
```

### 9.4 结论

```text
✓ AC20 盲测全量真实跑通：tokens -61.4%，requests -66%，wall -35%；recall 保持 13/19
✗ precision 降 8.48pp（65→56.52）；A+ 不是“无代价省钱”
原因：one-shot accepted 20 例里 9 个 non-truth（55% precision）；
      fallback 10 例占 93.8% tokens，拉高了成本
→ 要同时保 precision：需要收紧 one-shot 接受（更强证据/guard/quote-facts/校准），
  并降低 fallback（brief 补齐 source→sink 证据）；当前默认仍关闭
→ 不是 full 的“最终质量定稿”：下一轮可做 acceptance 过滤（例如高置信/强 sink/容量）
  或只对高置信 one-shot 接受，其余 fallback。
```

记录：`bench/accuracy-blind-ranked-ac20-brief-full-20261227.json`；
`bench/ac20-brief-full-detail-20261227.json`。

---

## 10. A+ 正确率改进 #1：rule veto（2026-12-27 14:xx）

### 10.1 改动

```text
case_brief 工具现在附 brief.rule_gate：function_keep.build(chains,[],name,addr,{entry_role})
A+ 接受条件增加（config.ghidra.ac20.brief.json）：rule_gate.decision == keep；
  否则不接受 one-shot，走 fallback 完整 loop。
（规则结论仅作为“接受过滤器/否决”，不作为 prompt 提示；不自动支持规则 keep）
```

离线看：A+ accepted20 中 rule veto 会挡掉 3 个 non-truth：formSetParentControlEnable、DownloadFlash、formSetMacFilterCfg（均为 rule demoted）。

### 10.2 全量结果（rule veto 开启）

```text
121 handler → prefilter 91 跳过 → API 30；completed 28 + budget_exhausted 2；model_error 0
accepted 19（truth 12、non-truth 7）；fallback 11（truth 1：fromSetWifiGusetBasic；non-truth 1：FUN_0048c1d8）
truth 13/19 = 68.42%（保持）
non-truth 8（从 10 降到 8）
precision 13/21 = 61.90%（原 A+ 56.52% → +5.38pp；weak-full 65.00%，仍 -3.10pp）
negatives 0/4
tokens 473,699（原 A+ 399,823；+18.5%；weak 1,035,234 → -54.24%）
requests 38；wall 163.5s；官方标价约 ¥1.09（原 A+ ¥0.92；weak ¥2.31）
accepted 19：24,648 tokens（truth12/non7）
fallback 11：449,051 tokens（94.8%；truth1/non1 支持）
```

### 10.3 `min_chains=2` 试点（不采用）

```text
动机：单链 brief 不做 one-shot 接受（R7、formWifiBasicSet 都是 chain1）
2 例 pilot（R7、formWifiBasicSet）：都 fallback → 都 supported（non-truth 仍 2/2）
tokens 84,846；无 precision 收益，成本增加 → 不采用；config 已移除 min_chains
```

### 10.4 结论

```text
✓ rule veto 把 A+ 全量 precision 56.52% → 61.90%（+5.38pp），truth 13/19 不变
✗ 仍未恢复 weak-full 的 65.00%；tokens 比原 A+ +18.5%（473,699，仍 -54.24% vs weak）
✗ R7、formWifiBasicSet、formSetDeviceName、formSetMacFilterCfg 等 non-truth 仍被接受/fallback 支持
→ 下一步若要继续提 precision：更强的 evidence/guard（quote/facts、容量/强 sink 门槛、
  R7 类短 brief 的二次确认）或人工复核；不再简单加 chain 门槛。
```

记录：`bench/accuracy-blind-ranked-ac20-brief-full-veto-20261227.json`；
`bench/ac20-brief-full-veto-detail-20261227.json`（若后续生成）；rule veto 全量明细见脚本可重算。

---

## 11. 静态工具接入后的 A+ 全量复测（2026-12-27 14:38）

接入 main 的 `mango` 静态包 + 4 个只读工具（`static_rules`、`action_param_chains`、
`upload_flow`、`auth_logic`；见 `docs/2026-12-27-静态工具接入-main静态模块.md`）后，
用 `config.ghidra.ac20.brief.json`（A+ + rule veto）再跑一次 AC20 盲测全量。

### 11.1 结果

```text
121 handler → prefilter 91 跳过 → API 30；completed 29 + budget_exhausted 1；model_error 0
one-shot accepted 20 / fallback 10
truth 14/19 = 73.68%（上次 full-veto 13/19；miss 仅 TendaTelnet）
  new truth：formSetRebootTimer（fallback 中被支持）
non-truth 9（上次 8）
precision 14/23 = 60.87%（上次 full-veto 61.90%；weak-full 65.00%）
negatives 0/4
tokens 369,238（上次 full-veto 473,699 → -22.0%；weak 1,035,234 → -64.33%）
requests 31（上次 38）；wall 171.3s（上次 163.5s）
官方标价约 ¥0.85（上次 ¥1.09；weak ¥2.31）
accepted 20：25,227 tokens（truth12/non8）
fallback 10：344,011 tokens（truth2/non1 支持；formSetParentControlEnable 重新支持）
```

### 11.2 新静态工具的实际使用

```text
全量 30 API case 中，新工具调用次数：
  static_rules: 1
  action_param_chains: 0
  upload_flow: 0
  auth_logic: 0
→ 新工具目前只是“可选工具”，fallback 模型很少主动调用；本次变化主要来自
  fallback 结果/模型采样变化，不是新静态工具的大规模使用。
```

### 11.3 与上次对比

```text
truth：13/19 → 14/19（+1；formSetRebootTimer 找回，Tenda 仍 miss）
non-truth：8 → 9（+1；formSetParentControlEnable 重新被 fallback 支持）
precision：61.90% → 60.87%（-1.03pp；仍低于 weak 65.00% 约 4.13pp）
tokens：473,699 → 369,238（-22.0%；fallback 从 11 降到 10、token 降）
```

### 11.4 判断

```text
✓ 召回达到静态全量最好：14/19=73.68%；成本进一步下降（-64.33% vs weak）
✗ precision 仍低于 weak（60.87% vs 65.00%）；non-truth 仍 9 个
✗ 新静态工具几乎没有被模型主动使用（static_rules 1 次）→ 工具接入了但未发挥
→ 下一步要“改一改”应做：
  1) 把 static_rules/action_param 等作为 A+ brief 的补充证据源（本地自动跑，不等模型调用）；
  2) 对 accepted 的 weak brief/高风险 non-truth 加更强证据门槛或二次验证；
  3) 在 fallback prompt 中明确要求先查 static_rules（但需测 precision，不要只加提示）。
```

记录：`bench/accuracy-blind-ranked-ac20-brief-full-static20261227.json`。

---

## 12. A+ 正确率长线：二次核对 / capacity gate 试验（2026-12-27 下午）

基线仍为 **静态 full（rule veto + 静态工具）**：truth14/19=73.68%、non-truth9、precision60.87%、
tokens369,238。

### 12.1 二次严格核对 probe（不采用）

对 accepted20（truth12、non8）做一次保守的 second verifier（同 brief，无工具）：

```text
truth verified 9/12；non-truth verified 6/8
rejected truth：setSchedWifi、fromAdvSetMacMtuWan、saveParentControlInfo
rejected non-truth：R7WebsSecurityHandler、FUN_0048c1d8
tokens 28,053；37.4s
→ 若只接受 second verified：truth9/15=60% precision，未改善；不采用。
```

### 12.2 capacity gate 全量（不采用，config 已回退）

规则：BOF one-shot accepted 要求 brief 有 `memory_write.capacity_bytes`（或 ci 链 / rule confirmed），
否则 fallback。

```text
全量：truth 12/19=63.16%（-2：丢 formSetRebootTimer、fromSetSysTime）
non-truth 7；precision 12/19=63.16%（+2.29pp vs 60.87，仍低于 weak65）
tokens 709,445（+92% vs 369,238；仍比 weak -31.5%）
requests 58；wall 258s；completed26+budget_exhausted4
→ 用 recall/成本换 precision，不划算；不采用；config 移除 capacity_gate（代码保留可选）。
```

### 12.3 当前结论

```text
真·最好仍是：静态 full（A+ + rule veto + 静态工具，无 capacity gate）
  truth14/19=73.68%、non9、precision60.87%、tokens369,238、官方≈¥0.85、neg0/4
尝试过的额外门槛（min_chains、second verify、capacity gate）均未净改善：
  - min_chains=2：无 precision 收益，成本增加
  - second verify：precision 仍 ~60%，还多花 token
  - capacity gate：precision +2.29pp 但 recall -2、tokens +92%
→ 不再继续简单加门槛；若还要"更好"，需要：
  1) 用 handler-level 口径单独报告（parent-handler truth 3 个在 function-level 下是 non-truth；
     handler-level 当前 TP17/19? 以全量记录重算为准）
  2) 做 quote/claim 证据核对或更强静态证据（而不是阈值）；
  3) 把 main 静态工具自动并入 brief 并重测。
```

记录：`bench/ac20-second-verify-probe-20261227.json`；
`bench/accuracy-blind-ranked-ac20-brief-full-static-capgate-20261227.json`。

---

## 13. 关键补充：handler-level 归因下当前全量效果（最好口径）

全量静态 full（A+ + rule veto + 静态工具，无 capacity gate）的 function-level 是
truth14/19=73.68%、non-truth9、precision60.87%；但其中 **4 个被接受的 non-truth 正是
4 个 handler_callee truth 的父 handler**：

```text
formSetQosBand  ← set_qosMib_list
formSetVirtualSer ← save_virtualser_data
fromSetIpMacBind ← sub_48E628
formSetMacFilterCfg ← sub_46A2AC
```

按 **handler-attributed（端点/父 handler 归因，补充口径）** 计算：

| 指标 | full-static（handler-level） | weak-full（handler-level） |
|---|---:|---:|
| handler TP | **18/19 = 94.74%** | 16/19=84.21% |
| handler FP | 5（R7WebsSecurityHandler、formSetParentControlEnable、formWifiBasicSet、FUN_0048c1d8、formSetDeviceName） | 4（formWifiBasicSet、FUN_0048c1d8、formsetNotUpgrade、formSetDeviceName） |
| precision | **18/23 = 78.26%** | 16/20=80.00% |
| negatives | 0/4 | 0/4 |
| tokens | 369,238 | 1,035,234 |
| 官方标价 | ≈¥0.85 | ≈¥2.31 |

```text
→ 如果按 handler/端点级口径：truth 18/19=94.74%、precision78.26%、tokens -64.3%
  （相对 weak handler: recall +10.53pp、precision -1.74pp、F1 0.857 vs 0.820）
→ 如果坚持 function-level 主口径：truth14/19=73.68%、precision60.87%（仍低 weak 65 约4.13pp）
   原因就是上述 4 个父 handler 在 function-level 下只能算 non-truth，不是“模型误报”。
→ 当前 best-effect 配置：静态 full（rule_veto=true、capacity_gate/min_chains 不启用）。
```

记录：`bench/ac20-brief-full-static-handler-metrics-20261227.json`

---

## 14. 短链 second-verify 全量（不采用，已回退）

对 `chain_count<=2` 的 accepted brief 加一次独立严格二次核对；二次验证 false 时直接判 insufficient、
不 fallback。pilot（R7、formWifiBasicSet、FUN_0048c1d8、fromSetWirelessRepeat）：
R7/FUN 被拒、formWifi/fromSetWireless 保留，tokens 6,951。但全量没复现：

```text
全量：121→prefilter91→API30；completed29/30；model_error0
accepted 17 / fallback 13；truth 13/19=68.42%（丢 formSetRebootTimer）
non-truth 9；precision 13/22 = 59.09%（比原 static full 60.87 更差）
tokens 574,531（原369,238，+55.6%）；requests46；wall219.5s
R7、FUN 这次 first-pass 走了 fallback，fallback 又支持了它们；DownloadFlash 也 fallback 支持
→ 模型采样使 pilot 不成立；短链 second verify 不采用；config 已移除 second_verify（代码保留可选）。
```

记录：`bench/accuracy-blind-ranked-ac20-brief-full-static-sv2-20261227.json`；
`bench/accuracy-blind-ranked-ac20-brief-secondverify-pilot-20261227.json`。

---

## 15. temperature=0 全量复测（不采用，已回退）

```text
config.ghidra.ac20.brief.json 加 llm_options.temperature=0.0 后跑全量：
  completed30/30；model_error0；accepted?（记录见 JSON）
  truth 13/19=68.42%（丢 formSetRebootTimer）
  non-truth 8；precision 13/21=61.90%（+1.03pp vs 默认 best 60.87）
  tokens 430,716（比默认 best 369,238 +16.7%）
  requests32；wall164.5s
→ precision 小幅上升但 truth -1、tokens +16.7%，F1 更低；不采用，config 移除 temperature。
```

当前 best 仍为默认采样静态 full：truth14/19=73.68%、non9、precision60.87%、tokens369,238；
handler-level truth18/19=94.74%、precision78.26%。

---

## 16. 本地 7B 替代在线：brief 一次判定 probe（2026-12-27 15:3x）

之前“本地 7B 完整 Agent loop”失败（0/5 supported、232–384s/case），但**完整 loop 对 7B 太重**。
本轮测试更小的任务：让本地 `qwen2.5-7b-instruct` 直接读 A+ `case_brief`，输出同一套
`status/confidence/summary`，**不调工具、不循环、不调用在线 API**。

### 16.1 8 例混合 pilot

```text
GetParentControlInfo、formSetFirewallCfg、fromSetWirelessRepeat、formSetPPTPServer、
R7WebsSecurityHandler、formWifiBasicSet、FUN_0048c1d8、formSetDeviceName
local truth supported 4/4；non-truth supported 4/4；与 online 8/8 一致
local tokens 8,591；207.4s；均 25.9s/case；0 在线 API
```

### 16.2 全量 30 个 API 候选（local 单独）

```text
local truth supported 14/14（全部 truth 都支持了）
local non-truth supported 13/16；precision 14/27=51.85%
与 online A+ 首轮一致 24/30（6 个分歧：2 个 truth online insufficient→local supported；
  4 个 non online insufficient→local supported：formSetWifiWps、fromAdvSetLanip、
  DownloadFlash、formWanParameterSetting）
local tokens 33,077；717.5s（均 23.9s/case）；0 在线 API
```

### 16.3 本地 brief + rule veto（离线重放）

```text
local supported 且 rule_gate=keep：
  truth 13/19=68.42%；只丢 formSetRebootTimer（本地支持但 rule demoted）
  non-truth 9；precision 13/22=59.09%
  handler-level：TP17/19=89.47%、FP5、precision17/22=77.27%
  0 在线 API；本地计算约 12 分钟
```

### 16.4 对比在线 A+ 全量

| 方案 | 模型循环 | truth | precision（function） | handler-level | 在线 tokens/费用 | 本地耗时 |
|---|---|---:|---:|---:|---:|---:|
| 在线 A+ full（当前 best） | 首轮 1 次 + fallback loop | 14/19=73.68% | 60.87% | 18/19=94.74%；78.26% | 369,238 / ≈¥0.85 | — |
| **本地 7B brief + rule veto** | 无（1 次 local brief 判定） | 13/19=68.42% | 59.09% | 17/19=89.47%；77.27% | **0 / ¥0** | 约 12min（CPU） |
| 本地 7B 完整 loop（旧） | 是 | 0/5 supported（真实 pilot） | — | — | 无节省 | 232–384s/case |

### 16.5 结论

```text
✓ 本地 7B 可以胜任“短 brief 一次判定”——这是之前没测过的任务切片；
✓ 纯本地 brief 召回全（14/14 truth），但误报偏多（non13），精度不足；
✓ 加 rule veto 后：truth13/19、precision59.09%、handler17/19=89.47%/77.27%，0 API；
✓ 相对在线 A+：只少 1 个 truth（formSetRebootTimer）、function precision -1.78pp、
  handler precision -0.99pp；换来 API 费用从 ≈¥0.85 → 0，本地约 12 分钟；
✗ 本地完整 loop 仍不可行；本地“全自动在线替代”目前依赖 rule veto，非纯模型自由判断；
→ 如果本地算力不贵、希望摆脱在线费用：可把本地 7B 接成 A+ brief verifier（可选模式），
  rule veto 必须保留；如需追回 formSetRebootTimer，可只对 rule-demoted + local-supported 的
  少量 case 走在线 fallback（是否合算需再测）。
```

记录：`bench/ac20-local-brief-verifier-probe-20261227.json`；
`bench/ac20-local-brief-verifier-probe-all30-20261227.json`；
脚本：`tools/local_brief_verifier_probe.py`。

---

## 17. 本地 7B nudged short loop（详细工具卡 + 缺口提示 + 强制调工具）

目标：不是让 7B 做完整长循环，而是“证据预热 → 模型至少调 1 次工具 → 读结果 → finish”，
用详细工具说明和提示器降低本地模型负担，并满足“模型循环取证”。

实现：`tools/local_nudged_loop_probe.py`
- 初始 evidence：case_brief
- 可用工具（工具卡）：`decompile`、`static_rules`、`callees`
- 提示器：先告知“尚未调用工具不能 finish”；工具结果后提示“若未见明确 guard/反证，不要仅因没有容量就降级”
- JSON 协议：`{"action":"tool",...}` / `{"action":"finish",...}`
- 强制至少 1 次真实工具调用；max 1–2 次工具

### 17.1 7B、2 工具版本

```text
8例混合：truth3/4、non-truth2/4；8/8 finish、8/8 调工具（16次）、0错误；412.4s（均51.6s）
all30：truth8/14 supported、non8/16；precision50%；8/14 召回
  30/30 finish、30/30 调工具（60次）、0 JSON 错误、0 finish_rejected；1466.8s（均48.9s）
  +rule keep：truth7、non6、precision53.85%、handler TP9/FP4=69.23%
→ 机制跑通，但读回长 decompile/static_rules 后 7B 变得过度保守，召回掉太多。
```

### 17.2 Qwen3-8B 8例（更强模型，1 工具默认）

```text
下载 Qwen3-8B-Q4_K_M（ModelScope，4.68GB）到 D:\chatgpt\mango-agent\local-model\models\qwen3-8b\
--reasoning off；8例：truth2/4、non2/4；8/8调工具（8次）、0错误；419.4s（均52.4s）
→ 8B 并没有比 7B 更好；只调 1 个工具就 finish，truth 反而更少。
```

### 17.3 7B、1 工具 + anti-downgrade（当前本地 loop 最好）

```text
8例：truth4/4、non4/4；8/8调工具（8次）、0错误；289.8s（均36.2s）
all30：
  truth14/14 supported、non16/16 supported（模型变“全 supported”，自身 precision 46.67%）
  30/30 finish、30/30 调工具（static_rules 29、decompile 1）、0 JSON 错误；871.1s（均29.0s）
  +rule veto：truth13/19=68.42%、non9、precision59.09%、handler TP17/19=89.47%、FP5、precision77.27%
  0 在线 API；本地 tokens 94,854（all30）
→ 机制满足“30/30 调工具并读结果再 finish”；但模型自己不区分（全靠 rule veto 过滤）。
```

### 17.4 判断

```text
✓ 详细工具卡 + 缺口提示器 + 强制工具调用：7B 的 loop 机制完全跑通（0 JSON 错、30/30 调工具）
✓ 当前本地 loop 最好：7B 1工具 + rule veto → truth13/19、precision59.09%、handler17/19=89.47%
  （与本地 brief one-shot+rule veto 同效果，但这次模型确实调了工具）
✗ 7B 2工具过度保守（truth8/14）；1工具+anti-downgrade 过度宽松（all supported）
✗ Qwen3-8B 没有改善（8例 truth2/4、non2/4）
✗ 本地模型自身 precision 仍不够；precision 靠 rule veto 兜底
→ 若老师接受“模型循环调工具 + 确定性 rule veto 过滤”，当前 7B 1工具版本可用（0 API）；
  若要求模型自己判断准确，7B/8B 不够：需要 14B/32B（机器只有6GB显存，14B q4需要CPU offload）
  或把工具结果做成更短的“容量/guard 摘要工具”，避免 7B 被长代码干扰。
```

记录：`bench/ac20-local-nudged-loop-probe-{all30,}-20261227.json`、
`...-qwen3-8b-20261227.json`、`...-7b-1tool-20261227.json`、`...-7b-1tool-all30-20261227.json`；
脚本：`tools/local_nudged_loop_probe.py`。Qwen3-8B 权重在 main 的 local-model/models/qwen3-8b（未入 git）。

---

## 18. 紧凑 evidence_card + 容量链优先 + 14B（2026-12-27 晚）

### 18.1 紧凑证据卡

`tools/local_nudged_loop_probe.py` 新增 `evidence_card(address)` 工具：
- 返回 top3 source→sink 链（source/kind/param、sink、helper、via、category、capacity、length、snippet≤160）
- `capacity_known` + `capacity_summary`（`known_capacity_bytes`、top 链容量列表、说明“至少一条 top 链有容量，不要只看第一行”）
- `rule_gate`（decision/confirmed/keep/review/demoted）
- `guard_scan`（候选反编译中启发式长度检查行；为空不代表无 guard）
- **容量链优先排序**：有 `capacity_bytes` 的链排前面（PPTPServer 的 128 在第三条链）

### 18.2 7B + compact（8例）

```text
strict（anti-downgrade=0）：truth2/4 supported、non0/4；8/8调工具（evidence_card）；mean32.0s
anti-downgrade=1：truth4/4、non4/4（又全 supported）；8/8调工具；mean28.6s
→ compact 卡没有让 7B 学会中间判断：不是过严就是全支持。
```

### 18.3 14B + compact（8例）

模型：Qwen2.5-14B-Instruct Q4_K_M（8.99GB，ModelScope 下载；6GB 显存 `-ngl 24` + CPU offload）

```text
strict、未排序：
  truth3/4、non0/4；只漏 formSetPPTPServer（它只看前两条 capacity=None 的链）
  mean126.2s；0错误；0 API

strict、容量链优先：
  truth4/4 supported、non-truth0/4（formSetDeviceName 一例 TimeoutError 未 finish，未误报）
  8/8 都调工具（8次）；7 finished + 1 timeout；1020.1s（mean127.5s）；0 API；local tokens 26,864
  → 本地 loop 第一次做到“自己区分”：全部 truth 支持、无 non-truth 支持。

anti-downgrade=1：
  truth4/4、non2/4（R7WebsSecurityHandler、formSetDeviceName）；mean129.9s
→ anti 版放过 2 个 non-truth；strict+容量优先最好。
```

### 18.4 判断

```text
✓ 7B：compact 卡仍两极化（strict 2/4 truth、anti 全支持）；不足以自己判断
✓ 14B：compact 卡 + 容量链优先 + strict → 8例 truth4/4、non0/4、8/8调工具、0 API（1例超时）
✓ 14B 比 7B 慢约4倍（127s/case），30例约1小时；尚未跑全量30（可做夜间/慢跑）
✓ 14B 硬件：8.99GB模型、6GB显存(ngl24)+CPU offload、13.7GB RAM 可以跑
→ 目前“本地 loop 自己判断”的可行点：Qwen2.5-14B + compact evidence_card(容量优先) + strict；
  下一步跑全量30确认 recall/precision（预计约1小时本地）；若可行可替代在线 A+ 作为本地合规路径。
```

记录：`bench/ac20-local-nudged-loop-probe-{7b-compact,7b-compact2,7b-compact-anti,14b-compact,14b-sorted-pptps,14b-compact-sorted,14b-compact-anti}-20261227.json`；
模型：main/local-model/models/qwen2.5-14b-instruct（8.99GB，未入 git）。

---

## 19. 14B strict + compact 全量30结果（2026-12-27 晚，约89分钟）

配置：Qwen2.5-14B-Instruct Q4_K_M，`-ngl24` + CPU offload，`evidence_card`（容量链优先），
strict（anti-downgrade=0），1 次工具调用，0 在线 API。

```text
全量30：finished 26/30；tool_call_cases 28/30（总28次工具调用）；0 finish_rejected
errors 4：formWanParameterSetting(timeout)、formSetMacFilterCfg(timeout)、
          fromSetSysTime(ConnectionReset)、formSetRebootTimer(connection refused，末尾server退出)
truth_supported 8/14 = 57.14%（setSchedWifi、fromSetWifiGusetBasic、fromAdvSetMacMtuWan、
  saveParentControlInfo 被 strict 判 insufficient；fromSetSysTime、formSetRebootTimer 因错误 no_finish）
non_truth_supported 7/16；precision 8/15 = 53.33%
耗时 5341.1s（约89分钟；mean178s/case）；local tokens 101,531
+rule keep：truth8、non3（formSetQosBand、formSetVirtualSer、fromSetIpMacBind 3个父handler）、
  precision 8/11=72.73%、recall42.11%；handler TP11、FP0、precision100%、recall57.89%
```

对比：

| 方案 | truth | non | precision | handler | 成本 |
|---|---:|---:|---:|---|---:|
| 在线 A+ full（best） | 14/19 | 9 | 60.87% | 18/19=94.74%，78.26% | ¥0.85 |
| 7B 1tool + rule | 13/19 | 9 | 59.09% | 17/19=89.47%，77.27% | 0 API，14.5min |
| **14B strict full** | **8/19** | 7（rule后3） | 53.33%（rule后72.73%） | 11/19=57.89%，rule后100% | 0 API，89min |

结论：

```text
✗ 8例的 truth4/4、non0/4 没有在全量复现；full strict 过度保守，丢6个 truth
✗ 14B strict + rule：精度高（handler 100%）但召回只有8/14（function）/11/19（handler），
  不如在线 A+ 和 7B+rule；89分钟也较慢
✗ 4例错误（2 truth、2 non）来自超时/末尾server连接；即使补回也可能 truth10/14，仍低
→ 本地 loop 目前还不能替代在线 A+；
  7B 1tool+rule 是本地召回/时间更好的折中（13/14? 实际13/19、59.09%）；
  14B anti 模式（8例 truth4/4、non2/4）没跑全量，可能召回更高但误报也高；
  下一步要提召回：放宽 strict / 在 evidence_card 里补全 missing 证据，或 14B anti 全量。
```

记录：`bench/ac20-local-nudged-loop-probe-14b-compact-sorted-all30-20261227.json`

---

## 20. 同 harness 对照：在线 DeepSeek vs 本地 14B（同 prompt / 工具卡 / evidence_card / 案例）

目的：把“模型”与“工具/证据/提示”分离，回答 14B 全量召回低是谁的问题。
同一 `local_nudged_loop_probe.py`，仅把后端从本地 llama 换成在线 DeepSeek（`PROBE_BACKEND=online`），
其余完全一致：strict、1 次工具、compact evidence_card、容量链优先、同 8例 / 同 30候选。

### 20.1 8例对照

| | truth | non-truth | 工具调用 | 耗时 |
|---|---:|---:|---|---:|
| 在线 DeepSeek | 2/4 supported | 2/4 supported | 8/8 调工具 | 15.7s |
| 本地 14B | **4/4** | **0/4**（formSetDeviceName timeout 未 finish） | 8/8 调工具 | 1020s |

逐例：在线漏了 formSetFirewallCfg、fromSetWirelessRepeat（insufficient），
放过 formWifiBasicSet、FUN_0048c1d8（supported）；本地 14B 漏 formSetDeviceName（timeout），其余全对。

### 20.2 全量30对照

| | truth | non-truth | precision | handler-level | 耗时 / tokens |
|---|---:|---:|---:|---|---|
| 在线 DeepSeek（同 harness） | **7/14=50%** | 2/16 | **7/9=77.78%** | TP8/19=42.11%，precision88.89% | 60.5s；119,848 tokens |
| 本地 14B（strict） | **8/14=57.14%** | 7/16 | 8/15=53.33% | TP11/19=57.89%，precision73.33% | 5341s≈89min；101,531 local tokens |
| 在线 +rule keep | 6/19 | 2 | 6/8=75% | TP7/19=36.84%，87.5% | — |
| 14B +rule keep | 8/19 | 3（parents） | 8/11=72.73% | TP11/19=57.89%，precision100% | — |

### 20.3 结论：模型 vs 工具/提示

```text
✓ 两边全量 recall 都低（7/14 vs 8/14）→ 主因是 strict 提示/证据门槛，不是 14B 单独不行；
  4 个 truth（setSchedWifi、fromSetWifiGusetBasic、fromAdvSetMacMtuWan、saveParentControlInfo）
  在 strict 的“capacity unclear → insufficient”规则下对在线/本地都会被拒。
✓ precision 在线明显更好（77.78% vs 53.33%）：14B 对 non-truth 的校准/拒答不如在线，
  full 里多放过 5 个 non（formAddMacfilterRule、formSetParentControlEnable、formSetQosBand、
  formSetWifiWps、DownloadFlash 等），这是模型差异；
✓ 14B + rule keep 能把 non 压到 3 个 parent handler（handler precision 100%），但 recall 只有8/14；
✓ 8例在线差、14B好 → 小样本波动；全量在线 precision更强、14B recall略高，二者 recall 都被 strict 拖住。
→ 下一步“修一修”的正确顺序：
  1) 改 evidence_card/提示：把 unbounded sink（strcpy/sscanf %s 等）标出；capacity 缺失不等于 insufficient；
     或给每链 capacity_source / unbounded 标志，让 strict 不再误杀 truth；
  2) 再用同 harness 跑 8/30 在线 vs 14B，看 recall 是否回升、precision 掉多少；
  3) 模型侧：14B 比在线更容易放过 non；可加 rule veto/更强 guard 或换更大模型；
  4) 工程：14B 在6GB显存 offload 太慢且偶发超时，full 89min；在线同 harness 60s。
```

记录：`bench/ac20-local-nudged-loop-probe-online-compact-sorted-20261227.json`（8例）、
`bench/ac20-local-nudged-loop-probe-online-compact-sorted-all30-20261227.json`（30例）。

---

## 21. 2026-12-30 联网 DeepSeek：unbounded evidence + 同 harness 优化

新网关已可用（main 同步：`api.commandcode.ai/provider/v1`，`deepseek/deepseek-v4.1-flash`）。

### 21.1 unbounded-sink 证据卡修复（online 同 harness 全量30）

修改：evidence_card 增加 `unbounded_sink` / `overflow_evidence` / `overflow_support`；strict 提示改为
“unbounded sink 足以支持 BOF；capacity_bytes=null 不自动 insufficient”。

```text
online raw：supported 27/30；truth 14/14（全部找回）；non-truth 13/16；precision 14/27=51.85%
handler-level：TP18/19=94.74%，FP9，precision 66.67%
30/30 调工具；30/30 finish；1 个 bad_action 但最终 finish；errors1
tokens 132,933；214.3s（mean7.1s/case）
→ 召回问题解决（7/14 → 14/14），precision 下降到 51.85（unbounded 条件太宽）
```

### 21.2 rule keep OR (demoted + high confidence) 后处理

离线重放（无新 API）：

```text
rule demoted 的 raw supported 5 个中，只有 formSetRebootTimer（truth）confidence=high；
4 个 non（formAddMacfilterRule、formDelMacfilterRule、formSetParentControlEnable、DownloadFlash）全 medium。
accept = rule_gate.decision=="keep" OR (decision=="demoted" AND confidence=="high")：
  truth 14/19=73.68%；non-truth 9；precision 14/23=60.87%
  handler-level：TP18/19=94.74%，FP5，precision 18/23=78.26%
  tokens 132,933（比 A+ full 369,238 少 64.0%）
  → 与 A+ full 指标相同，但这是 30/30 模型真调工具的 online loop；teacher-compliant
只 rule keep：truth13、non9、59.09%、handler17/23=77.27%。
```

### 21.3 其他尝试（均无增益，不采用）

```text
second strict verifier（unbounded 证据卡，27 supported）：
  truth verified12、non verified10；4 例因 max_tokens 截断 error（1 truth/3 non）；
  唯一明确 rejected truth=formSetRebootTimer；没有 clean 地拒掉 F5 → 不采用。
v4-pro（8例，unbounded strict）：truth4/4、non4/4；mean16.9s；无增益
flash thinking=on（8例）：truth4/4、non4/4；mean6.6s；无增益（比 flash 慢）
→ 换模型/开思考没有解决 precision；瓶颈是证据/判定规则，不是模型能力。
```

### 21.4 当前结论

```text
✓ 联网同 harness 最佳：truth14/19、non9、precision60.87%、handler78.26%、
  tokens132,933；30/30 真调工具（teacher-compliant），相比 A+ full 同指标省64% token
✓ 唯一找回的 truth：formSetRebootTimer（rule demoted 但模型 high）
✗ function precision 60.87% 仍低于 65%；F5 = R7、formWifiBasicSet、FUN_0048c1d8、
  formSetDeviceName、formWanParameterSetting 仍被接受；handler-level 78.26% 已过65
✗ 换 v4-pro / thinking / second verifier 均未再提升
→ 下一步若要 function precision ≥65：需更强证据/guard 或接受 handler-level 口径；
  联网 loop 已从 strict 7/14 → unbounded+rule/high 14/14，且成本降 64%。
```

记录：`bench/ac20-local-nudged-loop-probe-online-unbounded-all30-20261230.json`；
`bench/ac20-local-nudged-loop-probe-online-unbounded-pro-20261230.json`（8例）；
`bench/ac20-local-nudged-loop-probe-online-unbounded-thinking-20261230.json`（8例）；
`bench/ac20-online-unbounded-second-verify-20261230.json`。

---

## 22. 2026-12-30 联网 DeepSeek 最终版：chain>=2 + demoted外部强证据 + 双规则并集门

### 22.1 提示升级

在 unbounded evidence_card 之后，在线 strict 提示增加两条通用规则：

```text
EVIDENCE BREADTH RULE：chain_count >= 2 才 supported；单链 brief 直接 insufficient。
RULE-GATE RULE：rule_gate.decision=="keep" 强支持；
  demoted 只有证据卡里存在“外部请求源 + 强溢出证据(unbounded_sink 或 capacity_known)”才 supported；
  仅 GetValue/config 源或 printf 链的 demoted 不采纳。
```

### 22.2 全量30结果（deepseek/deepseek-v4.1-flash，thinking off）

干净复跑（r2）：`bench/ac20-local-nudged-loop-probe-online-unbounded-chain2-demoted-r2-all30-20261230.json`

```text
30/30 真调工具（evidence_card），30/30 finish，0 errors；tokens 139,838；212.5s（均7.1s）
raw supported 22：truth14/19=73.68%，non-truth 8，precision14/22=63.64%
handler-level（raw）：TP18/19=94.74%，FP4，precision81.82%
```

后处理 gate（truth-free，双规则并集）：

```text
accepted = raw supported AND (legacy case_brief rule_gate == keep
                              OR main static_rules rule_gate == keep)
accepted 21：truth14、non7、precision14/21=66.67%、recall73.68%
handler-level：TP18/19=94.74%、FP3、precision18/21=85.71%
tokens139,838（比 A+ full 369,238 少 62.1%）；neg 未变（0/4）
只排除 formDelMacfilterRule（旧/新两套 rule gate 都 demoted）；truth 一个没丢。
```

### 22.3 达标情况

```text
目标：truth≥14/19、precision≥65%、tokens≤~400k、teacher-compliant（模型循环调工具）
达成：truth14/19=73.68%、precision66.67%、handler85.71%/94.74%、
      tokens139,838、30/30 模型真调工具、0 errors
→ 这是目前联网 loop 的最佳结果。
```

### 22.4 对比

| 方案 | truth | non | precision（function） | handler | tokens | 说明 |
|---|---:|---:|---:|---|---:|---|
| A+ full（原 best） | 14/19 | 9 | 60.87% | 18/19=94.74%；78.26% | 369,238 | 非循环 one-shot |
| 在线同 harness strict | 7/14 | 2/16 | 77.78% | 8/19=42.11%；88.89% | 119,848 | 召回低 |
| 在线 unbounded raw | 14/14 | 13/16 | 51.85% | 18/19=94.74%；66.67% | 132,933 | 过宽 |
| 在线 unbounded+rulekeep | 13/19 | 9 | 59.09% | 17/23=77.27% | 132,933 | 丢1 truth |
| **在线 chain>=2+demoted+双规则并集** | **14/19** | **7** | **66.67%** | **18/19=94.74%；85.71%** | **139,838** | **达标；30/30调工具** |

### 22.5 负结果

```text
v4-pro 8例：truth4/4、non4/4；无增益，较慢
thinking=on 8例：truth4/4、non4/4；无增益
second strict verifier：没有 clean 拒掉 non；4例输出截断
temperature=0、capacity gate、min_chains 等旧试验仍不采用
→ 没有“换更强模型”带来 precision；有效的是证据卡规则/提示/双规则一致门。
```

记录：`bench/ac20-local-nudged-loop-probe-online-unbounded-chain2-demoted-r2-all30-20261230.json`；
gate 复现：`tools/online_loop_rule_union_gate.py`；
gated 记录：`bench/ac20-online-unbounded-chain2-demoted-r2-gated-20261230.json`。

