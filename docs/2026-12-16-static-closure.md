# 静态分析收尾报告（2026-12-16）

## 0. 范围

本报告覆盖静态分析阶段的两条线：

```text
规则线：确定性规则/分级
Agent 线：自主调用本地小工具或完整工具
```

不包括：

```text
动态验证（WSL/QEMU、PoC 实跑）
autopilot
external_report 采信策略
```

## 1. 规则线

### 1.1 最近改动

本轮对规则线做了通用化修复（无固件特判）：

```text
TAINT_RETURNERS：
  增加 strcpy/strncpy/strcat/strncat/sprintf/vsprintf/memcpy/memmove 等

validator 识别：
  不限于 sub_/FUN_ 命名；支持 0/1/false/true；单内容检查也可识别
  仍只进 review

裸路由：
  尝试支持裸标识符后发现 TRENDnet 数据表严重过映射，已回退；
  保留带 /、扩展名、前缀或 * 的精确路由形状
```

### 1.2 AC15 定向规则检查

```text
formSetIptv 0xb04d4：
  keep 2/2

formSetFirewallCfg 0xac678：
  keep 1/4，demoted 3

fromAdvSetLanip 0x5317c：
  keep 1/20，demoted 19
```

3 个真值函数都保留 keep 链。

### 1.3 AC15 5 入口 benchmark smoke

```text
formSetIptv             supported=2
formSetFirewallCfg      supported=2, insufficient=2
fromAdvSetLanip         supported=2, insufficient=18
formSetDeviceName       supported=1, insufficient=3
R7WebsSecurityHandler   supported=2
```

5 个入口全部 completed。

### 1.4 AC15 35 CVE 真值回归

运行：

```powershell
python -X utf8 bench\study_benchmark.py `
  --binary D:\chatgpt\ac15-reference\squashfs-root\bin\httpd `
  --entries bench\entries-ac15-truth35.json `
  --max-tools 24 --max-questions 8 --depth 2 `
  --out runs\study-bench\ac15-truth35-regression

python -X utf8 tools\summarize_truth_benchmark.py `
  --out runs\study-bench\ac15-truth35-regression `
  --truth data\agent-cve35-seeded.json `
  --report runs\study-bench\ac15-truth35-regression\truth-summary.json
```

结果：

```text
35 个真值入口全部 completed
keep：32
demoted：2
unresolved：1
review：0
```

与修复前基线对比：

```text
修复前：keep 32 / demoted 2 / unresolved 1
修复后：keep 32 / demoted 2 / unresolved 1
```

非 keep 的 3 个函数：

```text
formQuickIndex          0x4fef0  unresolved（0 条链）
formSetSafeWanWebMan    0x75108  demoted（1 条链）
fromWizardHandle        0x503c4  demoted（36 条链）
```

结论：本轮 TAINT_RETURNERS / validator 通用化修复
没有改变 AC15 35 CVE 真值的 keep 覆盖（32/35）。
该 35 真值回归在裸路由回退前运行；回退只影响数据表裸标识符映射，
TRENDnet 上已复验；AC15 上回退后的复跑待切回 AC15 后再确认。
完整摘要已保存为 `bench/ac15-truth35-regression-summary.json`。

注意：这是 35 个真值入口，不是 333 全量；完整 333 全量未在本轮运行。

### 1.5 TRENDnet

IDA 切到 TRENDnet TEW-818DRU 后完成复验。

方法：

```text
agent.py batch --collect-only
  → 181 个危险符号调用者
entry_chain.role
  → 47 个可达候选
statement_taint.analyze + function_keep.build
  → 函数级 keep/review/demoted/unresolved
```

脚本与结果：

```text
tools/validate_rule_candidates.py
runs/trendnet-rule-validate/rule-validation.json
runs/trendnet-rule-validate/rule-validation-baseline.json
```

门禁结果：

```text
table_handlers = 46
路由修复：
  backdoor* → sub_48CB0
  goform/wizardset* → sub_421B0
  **.gif → sub_C4D8
  wps.asp → sub_452E8
```

47 个可达候选判定：

```text
keep 5 / review 5 / demoted 7 / unresolved 30
```

当前结果与修复前 commit 7ac3ca3 **逐函数一致**（47/47 无差异）：

```text
当前：    keep 5 / review 5 / demoted 7 / unresolved 30
修复前：  keep 5 / review 5 / demoted 7 / unresolved 30
```

可见文档记录的旧基线是 `keep 4 / review 6`；差异来自 `sub_3B300`：
修复前代码同样把 `sub_3B300` 判为 keep，因此不是本轮改动引入的回归。
后续如要统一验收数字，需要明确以哪一版计数为准。

NTP 过滤器：

```text
sub_4A5A8：review（validated-by-sub_3FAE8 / strchr）
sub_3FF50：review（validated-by-sub_3FAE8 / strchr）
```

### 1.6 裸路由回退

验证过程中发现：本轮曾把裸标识符（`telnet` / `backdoor` /
`wps_display` 等）当作路由，导致：

```text
table_handlers：46 → 230
reachable：47 → 166
```

原因是镜像表扫描也会看到大量普通回调名。已回退裸路由支持；
回退后 TRENDnet 恢复为 table_handlers=46、reachable=47，
并与修复前 47/47 一致。

代价：真正无前缀/无扩展名/无 `*` 的裸路由暂时识别不到，
需要后续用上下文信号而不是简单枚举。

旧记录（修复前）：

```text
数据表 handler 45 → 46
NTP sub_4A5A8 / sub_3FF50 进入 review
```

## 2. Agent 线静态评测

### 2.1 样本

```text
AC15 httpd（与规则线相同 binary）
3 个 CVE 真值正样本：
  formSetIptv 0xb04d4（cmdi）
  fromAdvSetLanip 0x5317c（overflow）
  formSetFirewallCfg 0xac678（overflow）
1 个负样本：
  formMfgTest 0x4478c（cmdi）
```

样本很小，只用于静态收尾 smoke 级对比，不是全量准确率。

### 2.2 两组 Agent 方案

复现命令（AC15，IDA 需加载同一 binary）：

```powershell
# 本地小工具（detail/local）
python agent.py auto "只分析 seed 指定的函数 0xb04d4 formSetIptv ..." `
  --binary D:\chatgpt\ac15-reference\squashfs-root\bin\httpd `
  --focus cmdi --objective balanced --seed 0xb04d4

# 完整工具（complete-only；必须强制 allowlist，避免模型改用本地工具）
python agent.py auto "第一步调用 plugin.fwmap.run ..." `
  --binary D:\chatgpt\ac15-reference\squashfs-root\bin\httpd `
  --focus cmdi --objective balanced --tools "plugin.fwmap.run"
```

完整样本与指标见 `bench/agent-static-eval-results.json`。

#### A. 本地小工具（detail/local）

使用本地细粒度工具：

```text
functions / string_page / decompile
extract_chains / entry_role / classify_source
```

结果：

| 样本 | 类型 | 状态 | review | rounds | tools | 耗时 |
|---|---|---|---|---|---|---|
| formSetIptv | 真值 | completed | supported | 2 | 6 | 11.29s |
| fromAdvSetLanip | 真值 | budget_exhausted | insufficient | 6 | 13 | 15.73s |
| formSetFirewallCfg | 真值 | completed | supported | 2 | 6 | 15.39s |
| formMfgTest | 负样本 | completed | insufficient | 2 | 5 | 9.68s |

统计：

```text
真值 supported：2/3
真值 budget_exhausted：1/3
负样本 supported：0/1
evidence：全部 local_evidence
```

#### B. 完整工具（complete-only）

强制工具 allowlist：

```text
plugin.fwmap.run
```

不允许本地链/入口工具。结果：

| 样本 | 类型 | 状态 | review | rounds | tools | 耗时 |
|---|---|---|---|---|---|---|
| formSetIptv | 真值 | completed | insufficient | 3 | 3 | 286.92s |
| fromAdvSetLanip | 真值 | completed | insufficient | 2 | 3 | 281.28s |
| formSetFirewallCfg | 真值 | completed | insufficient | 2 | 3 | 268.18s |
| formMfgTest | 负样本 | completed | insufficient | 2 | 3 | 282.33s |

统计：

```text
plugin.fwmap.run 调用：4/4
真值 supported：0/3
负样本 supported：0/1
evidence：local_evidence=2（functions/string_page），tool_reported=1（complete 结果）
```

### 2.3 关键观察

1. **complete 结果仍是线索，strict guard 生效**

   complete-only 组 4 个样本都没有 supported；Agent 正确把 fwmap 完整结果标成
   `tool_reported`，并明确说需要本地链/入口证据。没有出现盲信完整工具。

2. **complete 结果截断导致目标覆盖不足**

   完整结果包含：

   ```text
   m2 前 25/184 端点
   m3 8 个候选
   auth 前 25/184 端点
   ```

   4 个样本里只有 `fromAdvSetLanip` 出现在 m2 展示的前 25 端点中；
   其余 3 个目标未出现。complete-only Agent 因此无法针对目标判断。
   这是 complete 模式当前的真实限制。

3. **完整工具很慢**

   单次 complete-only Agent 运行约 268–287s，而本地小工具约 10–16s。
   完整工具减少调用次数，但单次代价高。

4. **不强制时模型会优先本地工具**

   最初让 Agent “优先调用 complete”，模型仍全部选择本地工具，
   因此这组结果不能算 complete 组；正式 complete 组需要使用 allowlist 或更强约束。

### 2.4 TRENDnet 正常循环验证

在 IDA 加载 TRENDnet 后，验证“complete → 本地复核”的正常循环：

```text
run：runs/explore-20261216-200010-5d1bfd
任务：先调用 plugin.fwmap.run，再分析 sub_4A5A8 NTP 链是否被过滤
rounds=5 / tool_calls=9 / elapsed=172.81s
tools：functions, string_page, plugin.fwmap.run, entry_role,
       decompile, classify_source, extract_chains, ...
结果：completed / insufficient_evidence
```

Agent 的结论：

```text
sub_4A5A8 的时间/时区参数经 sub_3FAE8 过滤后才进入 nvram_set/sprintf/system
extract_chains 没有给出绕过过滤直达 system 的有效证据
strict guard 拒绝 supported
```

这组验证说明：

```text
1. complete 工具可以作为第一轮线索
2. Agent 会继续用本地工具复核
3. 遇到已过滤链时没有把它误报为 supported
```

### 2.5 AC15 扩样本 Agent 评测

清单：`bench/agent-eval-expanded.json`（8 个真值正样本 + 5 个负样本）
结果：`bench/agent-eval-expanded-summary.json`、`bench/agent-eval-expanded-results.json`

local 组（13 次）：

```text
正样本 supported：3/8
  formSetIptv、form_fast_setting_wifi_set、setSchedWifi
正样本 budget_exhausted：1/8（formSetFirewallCfg）
正样本 insufficient：4/8
  fromAdvSetLanip、formSetDeviceName、R7WebsSecurityHandler、addWifiMacFilter
负样本 supported：0/5
  2 个 contradicted，3 个 insufficient
耗时：10.39–24.92s
```

loop 组（complete → 本地复核，4 次）：

```text
complete 调用：4/4
target supported：0/4
负样本 supported：0/1
budget_exhausted：2/4
rounds：全部 6
tools：6–10
耗时：287–293s
```

结论：

```text
功能/边界：通过（循环、strict guard、负样本 0 误报）
效果/召回：未通过（local 3/8，loop 0/4；规则线 32/35）
complete 循环当前没有提升召回，反而耗时约 15–20 倍且容易耗尽轮次
```

### 2.6 召回修复后（2026-12-16 晚）

完整说明：`docs/2026-12-16-agent-recall-fix.md`

修复：

```text
helper/wrapper → function_by_name + decompile 并归属 handler
格式校验不是长度边界
不因长度上界/auth 未证明而把通过 strict guard 的 handler 链降级
评测预算 10 rounds / 24 tools
loop 使用 seed + complete prelude
```

结果：

```text
扩样本 local：8/8 supported，负样本 0/5
扩样本 loop（loop 修复前）：2/3 正样本 supported，负样本 0/1
AC15 35 真值 local：32/35 supported（与规则线 32/35 keep 一致）
```

35 真值 misses：

```text
formQuickIndex       0x4fef0  insufficient
formSetPPTPServer    0xb72e4  budget_exhausted
fromWizardHandle     0x503c4  insufficient
```

结论：

```text
local 召回：通过（8/8；35 真值 32/35，与规则线一致）
负样本：0/5 supported，没有观察到误报
loop：修复后 AC15 扩样本 3/3 正样本 supported，负样本 0/1（见 2026-12-17-loop-fix.md）
  fromAdvSetLanip 12 轮复测仍 insufficient（11 rounds / 9 tools）
  ↑ 这条是修复前复测；最终修复后 fromAdvSetLanip 已 supported
strict guard：未放宽
```

## 3. 规则线 vs Agent 对比

当前小样本：

```text
3 个真值：
  规则线：3/3 keep（链级 keep 数见上）
  Agent 本地小工具：2/3 supported，1/3 budget_exhausted
  Agent complete-only：0/3 supported，全部 insufficient（strict guard）
  负样本：Agent 两组都未 supported
```

注意：

```text
规则线输出 keep/review/demoted/unresolved
Agent 输出 supported/insufficient/contradicted
两者语义不同，不能直接把 keep 当 supported 等价比较。
```

## 4. 跨厂商

当前环境已找到三个厂商的 httpd：

```text
D:\chatgpt\ac15-reference\squashfs-root\bin\httpd   (Tenda AC15)
D:\chatgpt\ac20-reference\squashfs-root\bin\httpd   (Tenda AC20)
D:\chatgpt\trendnet-tew818dru\squashfs-root\usr\sbin\httpd (TRENDnet)
D:\chatgpt\mango-agent\runs\fwmap-baseline\dir816l-fwmap-unpack\7z\usr\sbin\httpd (D-Link DIR-816L)
```

### 4.1 D-Link DIR-816L 固件（新增非 Tenda/TRENDnet）

固件镜像：

```text
D:\chatgpt\20150722_1510_DIR_816LA1A_2.5.3_sdk-master.bin
sha256：e04f0b160adf8e78ad5876b164dd52f47acd1c1b46fb6d96f4aa1698be7079b5
```

binwalk 扫描：

```text
offset 0x160000：SquashFS 4.0 little-endian lzma，inode 1455
```

复用了旧 `mango-agent` 运行目录里已有的解包 rootfs：

```text
D:\chatgpt\mango-agent\runs\fwmap-baseline\dir816l-fwmap-unpack\7z
httpd sha256：8dc8fbaf8812afdb87af9ee482b9312be04eb56c759a1d5fd93708f468210ece
```

（当前 binwalk sandbox 没有 `sasquatch`，直接 `-e` 只能抽出 squashfs 镜像；旧目录里已有解包结果。）

在 D-Link httpd 上直接运行 `plugin.fwmap.run`：

```text
status=completed
content_mode=complete
environment={static: passed, dynamic: not_run}
routes=5
endpoints=1
candidates=8
auth_total=1
evidence_class=tool_reported
```

说明 fwmap 完整静态工具在 D-Link 固件上可以正常跑通，且仍是 tool_reported。

规则线（IDA 切到 D-Link 后）：

```text
batch collect-only：43 个危险符号调用者
roles：handler 2 / handler_callee 4 / unreachable 37
reachable：6
decisions：review 3 / unresolved 3
```

Agent smoke：

```text
目标：/index.cgi → FUN_00408850（IDA: sub_408850，role=handler_callee）
local：completed / insufficient（9 rounds / 11 tools / 24.03s）
loop： completed / insufficient（8 rounds / 13 tools / 181.75s，complete 1 次）
```

D-Link 无 CVE 真值标签，因此只验证可运行性与 strict guard，不计算召回。

## 5. 静态边界冻结

```text
complete 工具结果：
  tool_reported / hint，不能直接 supported

supported：
  必须有本地 handler/chain/request 证据，strict guard 不变

external_report：
  未启用；需要单独定义采信策略

动态验证：
  不属于静态收尾；当前 dynamic=not_run

autopilot：
  未接

规则线：
  通用化，不写固件特判；本轮 benchmark 不调用模型
```

## 6. 结论与剩余

已完成：

```text
规则线通用化修复 + 421 测试
AC15 定向规则检查
AC15 5 入口 benchmark smoke
AC15 35 CVE 真值回归：32/35 keep，与修复前基线一致
Agent 本地小工具 vs complete-only 静态对比（3 正 1 负）
Agent 扩样本：8 正 5 负；local 3/8 supported、负样本 0/5；loop 0/4
Agent 召回修复后：local 8/8，35 真值 32/35；负样本 0/5
Agent loop 修复后：AC15 扩样本 3/3 正样本，负样本 0/1
AC20 规则：19 真值 keep 7/19
AC20 Agent local：attributed 11/19（strict 7/19）；负样本 0/2
AC20 Agent loop：正样本 1/3，负样本 0/1
AC20 loop 修复后：1/3，与 local 同组一致；complete 4/4
fwmap 完整分析主路径：AC15 114 chains/52 kept/143 unprotected，与 fwmap 独立运行一致
Agent complete-only：formSetIptv supported，external_report，本地工具可选
工具接入简化：三步接入 + verify_tool VERIFIED=true + --complete-tool AC15 supported
AC20 rootfs 完整性：_ro 布局，check warning 误报；analysis view 结构正常
AC20 fwmap 完整流程：166 chains / 78 kept，与直跑一致；truth kept 5/19，any chain 7/19
AC15 全量 333：规则 202 reachable / keep 48 / truth keep 32/35；fwmap limit333 kept 26/35，any 32/35
AC15 全量准确率：keep 48 中 truth 32（66.7%）；5 个带标签负样本规则 1 keep、Agent 0/5
链/函数口径：fwmap kept 65 链条 → 39 函数，truth 26 → 66.7%；不能 26/65
准确率差异归因：7ac3ca3+当前validator 与当前代码结果相同；94.1%→66.7% 是 harness 口径差异
规则线恢复旧口径：legacy 默认，keep 34 / truth 32 = 94.1%，召回 32/35，负样本 0；Agent 未改
AC20 规则 legacy 回归：truth keep 8/19（旧 study 7/19），misses 未增加
AC20 全量候选：默认 cmdi focus 仅 32；改 --focus general 后 246 候选，truth 覆盖 16/19，keep 8/19
AC20 全量 keep：18（8 truth + 10 未标注）；CVE 标签占比 44.4%；负样本 0 keep
AC20 fwmap 全候选：httpd limit333，39 kept chains/18 函数，truth kept 5/19，占比 27.8%
D-Link 规则 legacy 回归：43→6 reachable；review3/unresolved3；与 baseline 一致
D-Link vs fwmap：规则 0 keep；fwmap httpd 1 kept（FUN_00408e70）；无真值不可比准确率
D-Link CVE 检查：NVD 15 条；httpd 真值函数 0；函数名均在独立 CGI（本 rootfs 无）
TRENDnet 规则 legacy：47 reachable；keep5/review5/demoted7/unresolved30；table46/route84；与 baseline 一致
TRENDnet CVE：1 条 CVE-2025-2958（httpd DoS，函数 unknown）；无函数级真值
Agent 最终回归（AC15）：truth35 33/35；扩样本 6/8、负样本 0/5；R7/fromAdvSetLanip 波动
非 Tenda/TRENDnet：D-Link DIR-816L fwmap 完整静态流程 completed
D-Link 规则：43 callers → 6 reachable（review 3/unresolved 3）
D-Link Agent：local/loop 均 insufficient（strict guard 生效）
AC15 稳定性：formSetIptv / R7 两轮稳定；fromAdvSetLanip 两轮 insufficient（波动）
TRENDnet 规则复验：47 可达，5 keep / 5 review / 7 demoted / 30 unresolved
  与修复前 commit 逐函数一致；table_handlers=46
  验证中发现裸路由过映射并已回退
TRENDnet Agent 正常循环：complete → 本地复核，NTP 过滤链 insufficient
工程边界与证据等级确认
```

仍需：

```text
1. fromAdvSetLanip 稳定性波动需要解决
2. AC20 loop 已复测：与 local 一致（1/3）；AC20 低召回是 local 无链/helper 问题
3. 333 全量仅 AC15 规则线已完成；fwmap 全 187 ELF 未跑
4. AC20 高召回未达标；AC15 高召回不能直接推广到 AC20/跨架构
5. fwmap 完整路径需在 AC20/TRENDnet/D-Link 复测；LLM/dynamic 未启用
```

## 7. 产物

```text
bench/study_benchmark.py
bench/entries-ac15-full.json
bench/entries-ac15-truth35.json
bench/entries-ac15-smoke.json
bench/agent-static-eval-results.json
bench/agent-eval-expanded.json
bench/agent-eval-expanded-summary.json
bench/agent-eval-expanded-results.json
bench/ac15-truth35-regression-summary.json
tools/summarize_truth_benchmark.py
tools/validate_rule_candidates.py
tools/run_agent_eval.py
bench/agent-eval-recall-summary.json
bench/agent-eval-recall1-local-results.json
bench/agent-eval-recall2-loop-results.json
bench/agent-eval-truth35-local-results.json
bench/ac20-truth19-rule-summary.json
bench/agent-eval-ac20-local-results.json
bench/agent-eval-ac20-local-summary.json
bench/agent-eval-ac20-loop-results.json
bench/agent-eval-loop-fix5-results.json
bench/agent-eval-ac20-loop-fix-results.json
bench/fwmap-triage-ac15-plugin.json
bench/fwmap-triage-ac15-consistency.json
bench/agent-eval-complete-ac15-results.json
bench/fwmap-tool-verification.json
bench/agent-complete-first-ac15-smoke.json
bench/fwmap-ac20-tool-verification.json
bench/fwmap-ac20-truth-eval.json
bench/fwmap-ac20-plugin.json
bench/fwmap-ac20-reference.json
bench/ac15-full333-rule-summary.json
bench/fwmap-ac15-full333-reference.json
bench/fwmap-ac15-full333-truth-eval.json
bench/ac15-full333-rule-legacy-summary.json
bench/ac20-rule-legacy-summary.json
docs/2026-12-17-loop-fix.md
docs/2026-12-17-fwmap-complete-path.md
docs/2026-12-17-tool-integration-simplified.md
docs/2026-12-17-ac20-rootfs-check.md
tools/rootfs_check.py
tools/eval_fwmap_truth.py
docs/2026-12-17-full333-ac15.md
docs/2026-12-18-legacy-rule-regression.md
tools/validate_rule_candidates.py（legacy 默认；wide 可选）
bench/dlink-rule-validation.json
bench/agent-eval-dlink-results.json
bench/agent-eval-ac15-stability-results.json
bench/agent-eval-ac15-stability-r2-results.json
bench/agent-eval-ac15-stability-summary.json
docs/2026-12-17-final-validation-report.md
docs/2026-12-17-final-validation-report.md
docs/2026-12-16-agent-recall-fix.md
docs/2026-12-16-static-closure.md
runs/study-bench/ac15-smoke-regression/
runs/study-bench/ac15-truth35-regression/
runs/trendnet-rule-validate/
runs/explore-20261216-*/（Agent eval）
```
