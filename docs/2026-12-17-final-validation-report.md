# 最终静态收尾验证报告（2026-12-17）

## 1. 范围

本轮完成 AC20 规则/Agent、D-Link/TRENDnet 跨厂商回归与 AC15 稳定性 spot-check。

```text
AC15 / AC20 / D-Link / TRENDnet：规则与回归均已完成
AC15 稳定性：已完成（fromAdvSetLanip 存在波动）
```

## 2. AC20 规则线

运行：

```powershell
python -X utf8 bench\study_benchmark.py `
  --binary D:\chatgpt\ac20-reference\squashfs-root\bin\httpd `
  --entries bench\entries-ac20-truth19.json `
  --max-tools 24 --max-questions 8 --depth 2 `
  --out runs\study-bench\ac20-truth19-regression
```

结果：

```text
19 entries completed
keep 7
review 1
demoted 2
unresolved 9
```

真值 keep：**7/19（36.8%）**

非 keep：

```text
formSetPPTPServer        unresolved
form_fast_setting_wifi_set unresolved
fromSetWirelessRepeat    review（3 keep / 2 review / 1 demoted）
formSetPPTPUserList      unresolved
formSetRebootTimer       demoted
fromSetSysTime           unresolved
sub_46A2AC               unresolved
set_qosMib_list          unresolved
save_virtualser_data     unresolved
sub_48E628               unresolved
TendaTelnet              unresolved
fromAdvSetMacMtuWan      demoted
```

说明 AC20 规则线明显弱于 AC15（AC15 32/35），大量函数无链或 unresolved。
摘要：`bench/ac20-truth19-rule-summary.json`

## 3. AC20 Agent local

样本：

```text
19 CVE 真值
2 个带标签负样本（formGetWanParameter、formStartWifiWps）
8 个 non_truth（未证明安全，不计误报）
```

结果：

```text
真值 strict（finding 地址等于 truth 地址）：7/19
真值 attributed（含 helper 归属到 handler）：11/19（57.9%）
带标签负样本 supported：0/2
non_truth supported：1/8（form_fast_setting_internet_set，未证明安全，不能算误报）
```

attributed 命中的 11 个：

```text
GetParentControlInfo
setSchedWifi
setSmartPowerManagement
fromSetRouteStatic
formSetFirewallCfg
fromSetWifiGusetBasic
saveParentControlInfo
sub_46A2AC        → finding 在 handler formSetMacFilterCfg（0x468f10）
set_qosMib_list   → finding 在 0x4a72b4，summary 指向 set_qosMib_list
save_virtualser_data → finding 0x481b1c，summary 指向 save_virtualser_data
sub_48E628        → finding 在 handler fromSetIpMacBind（0x48ea68）
```

未命中 8 个：

```text
formSetPPTPServer        insufficient
form_fast_setting_wifi_set insufficient
fromSetWirelessRepeat    insufficient
formSetPPTPUserList      insufficient
formSetRebootTimer       contradicted
fromSetSysTime           insufficient
TendaTelnet              insufficient
fromAdvSetMacMtuWan      insufficient
```

耗时 9.28–37.6 秒；工具 5–23 次；轮次 2–10。

注意：strict 地址匹配只有 7/19，是因为 AC20 真值包含 helper 级 CVE 函数，
strict guard 要求 finding 落在 handler；所以需要看 attributed 指标。
汇总：`bench/agent-eval-ac20-local-summary.json`

### 3.1 规则线 vs Agent

```text
规则 keep：7 个
Agent attributed：11 个
规则 keep 但 Agent 漏：0 个
Agent 命中但规则非 keep：4 个
```

Agent 多出来的 4 个：

```text
sub_46A2AC           规则 unresolved → Agent 归属 handler 后 supported
set_qosMib_list      规则 unresolved → Agent supported
save_virtualser_data 规则 unresolved → Agent supported
sub_48E628           规则 unresolved → Agent 归属 handler 后 supported
```

也就是说，在 AC20 上：

```text
规则线负责高置信度 keep
Agent 能补上部分规则 unresolved 的 helper 链
但仍有 8 个真值未被任何一方覆盖
```

### 3.2 AC20 未命中原因分类

从 8 个 miss 的 Agent 总结看，主要不是“没有调用工具”，而是：

```text
1. 目标函数内无链 / truth 不在当前函数：
   formSetPPTPServer        请求值只进 SetValue/strcmp
   form_fast_setting_wifi_set  helper set_idx_to_mib 仅 4 字节、反编译失败
   fromSetSysTime           extract_chains=0，helper 未取证

2. helper 链未形成 handler 级证据：
   formSetPPTPUserList       helper 内有路径但没有形成严格链
   fromSetWirelessRepeat     6 条诱导 sprintf 链，sink_verified=false

3. 来源被判定为配置而不是请求：
   TendaTelnet               GetValue("lan.ip") → config_api
   fromAdvSetMacMtuWan       GetValue → config_api

4. Agent 给出 contradicted：
   formSetRebootTimer        sscanf("%d:%d") + int 参数，不构成溢出
```

这类 miss 更接近：

```text
truth/函数映射差异、工具链取证上限、source 分类差异
```

而不是简单的“轮次不够”。下一步若要继续提升 AC20 召回，需要对这类
无链/助手失败/来源分类问题做工具层改进。

## 4. AC20 Agent loop

4 个样本：

```text
GetParentControlInfo   supported     3 rounds / 9 tools / 139.19s
formSetPPTPServer      insufficient  2 rounds / 7 tools / 128.66s
form_fast_setting_wifi_set insufficient 4 rounds / 12 tools / 137.40s
formGetWanParameter    insufficient  2 rounds / 7 tools / 139.00s
```

```text
complete 调用：4/4
正样本 supported：1/3
负样本 supported：0/1
```

## 5. 解读

```text
1. AC20 比 AC15 难很多：
   规则线只有 7/19 keep；
   Agent attributed 11/19，仍只有 57.9%。
2. Agent 比规则线多识别 4 个，主要靠 handler/helper 归属和本地链。
3. 但 AC20 上还不能算高召回；大量真值是 unresolved/无链。
4. loop 在 AC20 上 1/3，继续低于 local，与 AC15 结论一致。
5. 这说明“高召回”在 AC15 上成立，但不能直接推广到 AC20/跨架构。
```

## 5.1 D-Link DIR-816L 验证（IDA 切到 D-Link 后）

binary：

```text
D:\chatgpt\mango-agent\runs\fwmap-baseline\dir816l-fwmap-unpack\7z\usr\sbin\httpd
sha256 8dc8fbaf8812afdb87af9ee482b9312be04eb56c759a1d5fd93708f468210ece
```

规则线：

```text
batch collect-only：43 个危险符号调用者
roles：handler 2 / handler_callee 4 / unreachable 37
reachable：6
decision：review 3 / unresolved 3
```

可达函数：

```text
sub_408AE8  handler_callee  unresolved
sub_407E08  handler_callee  review
sub_40933C  handler_callee  review
sub_425700  handler         unresolved
sub_43736C  handler         unresolved
sub_442690  handler_callee  review
```

Agent smoke：

```text
目标：fwmap m2 的 /index.cgi → FUN_00408850（IDA: sub_408850）
IDA role：handler_callee（via sub_40933C, strcmp-chain）

local：completed / insufficient，9 rounds / 11 tools / 24.03s
loop： completed / insufficient，8 rounds / 13 tools / 181.75s
      complete 调用 1 次，仍为 insufficient
```

D-Link 没有 CVE 真值标签，因此：

```text
只能验证规则线和 Agent 能在该固件上运行、遵守 strict guard
不能据此计算召回率
```

## 5.2 AC15 重复稳定性 spot-check

清单：`bench/agent-eval-ac15-stability.json`

重复 2 轮（local，同一配置）：

| 函数 | 第 1 轮 | 第 2 轮 | 之前结果 | 稳定性 |
|---|---|---|---|---|
| formSetIptv 0xb04d4 | supported | supported | supported | 稳定 |
| R7WebsSecurityHandler 0x2f240 | supported | supported | supported | 稳定 |
| fromAdvSetLanip 0x5317c | insufficient | insufficient | supported ×2（扩样本/35 真值） | 不稳定 |

两轮明细：

```text
formSetIptv：4 rounds / 8 tools / 19.56s；4 rounds / 8 tools / 19.42s
R7：7 rounds / 15 tools / 30.07s；10 rounds / 17 tools / 35.42s
fromAdvSetLanip：
  9 rounds / 16 tools / 30.21s → insufficient
  10 rounds / 18 tools / 37.82s → insufficient
```

这说明：

```text
32/35 的高召回不是完全稳定的
fromAdvSetLanip 这类 helper 链深的目标存在波动
需要重复运行或更确定的 helper 链取证策略
```

## 5.3 loop 召回修复（2026-12-17 晚）

详细报告：`docs/2026-12-17-loop-fix.md`

根因：

```text
1. loop 评测 allowlist 缺少 function_by_name 等本地工具
2. gate 只把 0x 字面量视为已观察地址，不认 sub_XXXX / FUN_XXXX 名称
3. complete prelude 的完整 result 原文进入模型上下文（约 25KB）
4. loop 提示过度强调额外 helper 核实，比 local 更保守
```

修复后 AC15 扩样本 loop：

```text
formSetIptv         supported
formSetFirewallCfg  supported
fromAdvSetLanip     supported
formMfgTest         负样本 insufficient

正样本 supported：3/3
负样本 supported：0/1
complete 调用：4/4
耗时：276.85–290.68s
```

AC15 loop 已在该样本上与 local 相当。

AC20 loop 修复后 spot-check：

```text
GetParentControlInfo supported
formSetPPTPServer insufficient
form_fast_setting_wifi_set insufficient
formGetWanParameter 负样本 insufficient
→ 正样本 1/3，负样本 0/1，complete 4/4
```

与 AC20 local 在同样 3 个样本上一致（1/3）；AC20 miss 仍是 local 本身的
无链/helper 反编译问题，不是 loop 编排问题。

## 5.4 fwmap 完整分析主路径（2026-12-17 晚）

详细报告：`docs/2026-12-17-fwmap-complete-path.md`

```text
plugin.fwmap.triage：一次调用运行 fwmap triage 完整流程
输出归一化 findings/conclusions/artifacts
evidence_class=external_report
--accept-external-report：Agent 可直接采用外部完整结论
本地小工具保持可选
```

AC15 一致性：

```text
fwmap 自己运行：114 chains / 52 kept / 143 unprotected（576.6s）
plugin.fwmap.triage：114 chains / 52 kept / 143 unprotected（574.0s）
compare_fwmap_triage.py：match=true，diffs=[]
```

Agent complete-only：

```text
formSetIptv @ 0xb04d4：supported
2 rounds / 3 tools / 595.77s
只调用 plugin.fwmap.triage；未调用本地分析工具
evidence_classes：external_report 1 + local_evidence 2
```

说明：

```text
1. fwmap 的完整结论已能直接进入 Agent，且结果与 fwmap 独立运行一致
2. 这是 external_report 层级，不是本地 IDA strict supported
3. 本次一致性使用 --no-llm --no-verify 保证确定性
4. AC15 完整 triage 约 10 分钟
5. Agent summary 里出现过“httpd kept=64”的叙述错误（实际 43）；
   工具返回值/findings/对比脚本一致，后续提示已要求统计数字只引用 counts
```

## 5.5 工具接入简化（2026-12-17 晚）

详细报告：`docs/2026-12-17-tool-integration-simplified.md`

```text
三步接入：
  1. 准备工具环境
  2. 填配置卡 tools/tool_configs/fwmap.json
  3. python tools/verify_tool.py fwmap --rootfs ...

一条命令验证：
  direct vs plugin 对比
  match=True diffs=0
  VERIFIED=true
  marker=bench/fwmap-tool-verification.json

Agent 简化入口：
  agent.py auto "..." --binary ... --complete-tool plugin.fwmap.triage --rootfs ...
  自动构造 prelude args（只传 rootfs）
  自动 allowlist = complete + 本地工具
  自动 accept_external_report
  AC15 smoke：supported，0xb04d4，590.28s，2 rounds / 6 tools
```

逻辑不变：证据分级、strict guard、一致性门槛、负样本/真值回归、
不写固件特判、不自动安装/动态验证全部保留。

## 5.6 AC20 fwmap 完整流程测试（2026-12-17 晚）

详细报告：`docs/2026-12-17-ac20-fwmap-test.md`

```text
verify_tool 完整跑通：direct 386.8s / plugin 382.5s
binaries：httpd + wscd
chains：166；kept：78；confirmed：0
direct vs plugin：match=True，diffs=[]

AC20 19 truth：
  fwmap kept：5/19（26.3%）
  any chain：7/19（36.8%）
  规则 keep：7/19
  Agent local attributed：11/19

AC15 35 truth 对照：
  fwmap kept：23/35（65.7%）
  any chain：29/35（82.9%）
  本地规则/Agent：32/35
```

结论：fwmap 完整路径在 AC20 上自洽，但 kept 召回低于规则线和 Agent；
不能仅依赖 fwmap 完整结论达到高召回。AC20 召回低不是固件缺文件问题。

## 5.7 AC15 全量 333 / fwmap 全候选（2026-12-17 晚）

详细报告：`docs/2026-12-17-full333-ac15.md`

```text
规则线 333 全量：
  candidates=333；reachable=202（handler 126 / handler_callee 76 / unreachable 131）
  keep 48 / review 41 / demoted 13 / unresolved 100
  35 真值 keep 32/35（91.4%）；keep 48 中 truth 32

fwmap httpd --limit 333：
  chains 146；kept 65；confirmed 0
  kept 65 为链条数；去重 kept 函数 39（truth 函数 26，函数级标签占比 66.7%）
  truth any_chain 32/35（91.4%）
  truth kept 26/35（74.3%）

对比：规则 32/35 = Agent local 32/35 > fwmap kept 26/35
      fwmap any chain 32/35
```

限制：

```text
规则全量 = 333 个危险符号调用者候选，不是全部函数
fwmap 全候选 = httpd limit 333，不是全部 187 个 ELF
非真值 keep 的安全性未证明，66.7% 只是 keep 中 CVE 标签占比
```

链级/函数级校正：

```text
规则线 keep 是函数级（48）；fwmap kept 是链条级（65）
fwmap 去重 kept 函数 39，其中 truth 26 → 26/39 = 66.7%
链级 truth 函数链 40/65 = 61.5%，仅参考
不能再用 26/65 = 40% 表示 fwmap 准确率
```

准确率差异 A/B 归因：

```text
旧规则代码 7ac3ca3 + 同一 validate_rule_candidates：
  keep 48 / review 41 / demoted 13 / unresolved 100；truth keep 32/35
与当前代码完全一致
→ 94.1%→66.7% 不是最近规则代码造成的，而是旧 study/offline 口径
  与当前 validate_rule_candidates（只验证 reachable 202）不同
  旧口径：keep 34 / review 56 / demoted 18 / filtered 11 / unresolved 215
```

A/B 记录：`bench/ac15-full333-rule-ab.json`。

## 5.8 规则线恢复旧 AC15 口径（2026-12-17 晚）

`tools/validate_rule_candidates.py` 默认 `--keep-standard legacy`：

```text
handler endpoint + handler_only + readonly_filter + function_judge
external_wrapper 只到 fprintf 归 filtered
```

AC15 333：

```text
keep 34 / truth 32 → 94.1%
truth 召回 32/35
filtered 14 / review 41 / demoted 13 / unresolved 100
5 个带标签负样本：0 keep
```

与旧基线关键指标一致（keep34/truth32/94.1/召回32/35）；  
非 keep 分类与旧文档不同，旧基线包含旧 study/fact/model 复核层。  
Agent 侧未改；通用入口/链/来源能力保留；规则验证仍分钟级。

### 5.8.1 AC20 跨厂商回归（2026-12-18）

详细报告：`docs/2026-12-18-legacy-rule-regression.md`

```text
IDA：AC20
truth19：keep 8/19（旧 study 7/19）
decisions：keep 8 / demoted 2 / unresolved 9
misses 未增加；fromSetWirelessRepeat 由 review 变 keep
```

D-Link / TRENDnet 回归已完成；见 5.10 / 5.11。

AC20 全量补查（2026-12-18）：

```text
默认 cmdi focus：32 候选，truth 2/19
  → AC20 truth 多为 overflow，cmdi 不收集 strcpy/sprintf 调用者
--focus general：246 候选（reachable 160）
  truth：keep 8 / unresolved 7 / demoted 1 / not_in_rows 3（覆盖 16/19）
  负样本：0 keep
→ 全量候选已可运行，truth keep 仍为 8/19；下一步减少 unresolved + 补 3 个未入候选
```

AC20 全量准确率数据：

```text
keep 18 = 8 truth + 10 未标注
CVE 标签占比：8/18 = 44.4%（非严格精确率）
negatives：0/2 keep
10 个未标注 keep 中有 5 个是 AC15 已知 CVE 名
→ 严格精确率需要逐条标注；不能直接全算误报
```

## 5.9 AC20 fwmap 全候选（2026-12-18）

详细报告：`docs/2026-12-18-fwmap-ac20-full333.md`

```text
fwmap triage AC20 rootfs --binaries 1 --limit 333 --no-llm --no-verify
httpd：97 chains / 39 kept / 18 unique kept functions
truth19：kept 5/19（26.3%）；any chain 7/19（36.8%）
函数级标签占比：5/18 = 27.8%

对比：本地规则 general truth 8/19（42.1%）、keep 18（8 truth + 10 未标注）
默认 top2 fwmap：truth kept 5/19，函数级占比 17.9%
全 108 ELF 未跑；truth19 全在 httpd，不影响 truth 召回
```

## 5.10 D-Link 规则 legacy 回归（2026-12-18）

```text
43 候选 / reachable 6（handler 2、handler_callee 4）
decisions：review 3 / unresolved 3
与 bench/dlink-rule-validation.json baseline 完全一致
无 keep；strict guard 不变；无 CVE 真值，仅 smoke
```

## 5.11 TRENDnet 规则 legacy 回归（2026-12-18）

```text
IDA：TRENDnet TEW-818DRU httpd
181 candidates / reachable 47
decisions：keep 5 / review 5 / demoted 7 / unresolved 30
table_handlers 46 / route_strings 84

与 baseline 完全一致；keep 5：
  sub_3C334、sub_38A20、sub_3B300、sub_3BFE0、sub_13FA4
其中 4 个为 data-table/strcmp-chain handler_callee，被 endpoint-mapped 规则保留
```

准确率/负样本补记：

```text
keep 48 中 truth 32 → 66.7%（旧文档 32/34=94.1%，非同一口径）
5 个带标签负样本：规则线 1 keep（formGetWanParameter），Agent local 0/5
→ 本轮规则全量的准确率不是“和之前一样”；1 个带标签负样本被 keep
```

## 6. 仍需完成

```text
1. 更新最终验收表与文档并推送（已完成）
2. fromAdvSetLanip 不稳定性需要在后续回合解决
3. AC20 loop 修复后复测；AC20 高召回仍是未达标项
4. fwmap 完整路径需在 AC20/TRENDnet/D-Link 复测；LLM/dynamic 未启用
```

## 7. 产物

```text
bench/entries-ac20-truth19.json
bench/ac20-truth19.json
bench/ac20-truth19-rule-summary.json
bench/agent-eval-ac20.json
bench/agent-eval-ac20-local-results.json
bench/agent-eval-ac20-local-summary.json
bench/agent-eval-ac20-loop-results.json
runs/dlink-rule-validate/
bench/dlink-rule-validation.json
bench/agent-eval-dlink-results.json
bench/agent-eval-ac15-stability-results.json
bench/agent-eval-ac15-stability-r2-results.json
bench/agent-eval-ac15-stability-summary.json
runs/study-bench/ac20-truth19-regression/
runs/agent-eval-ac20-local/
runs/agent-eval-ac20-loop/
runs/agent-eval-dlink/
runs/agent-eval-ac15-stability/
runs/agent-eval-ac15-stability-r2/
```

## 5.12 Agent 最终回归（AC15，2026-12-18）

详细报告：`docs/2026-12-18-agent-final-regression.md`

```text
AC15 truth35：33/35 supported（94.3%）
  misses：formQuickIndex、fromAdvSetLanip
  耗时 805.2s

AC15 扩样本：6/8 supported；负样本 0/5
  misses：fromAdvSetLanip、R7WebsSecurityHandler

R7 在 truth35 supported、扩样本 insufficient → 轮次波动仍在
Agent 无代码改动；AC20 Agent 沿用之前 strict 7/19、attributed 11/19、负样本 0/2
```
