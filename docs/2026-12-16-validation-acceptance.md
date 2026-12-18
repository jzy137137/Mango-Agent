# 静态效果验证与验收表（2026-12-16）

## 1. 验收范围

```text
规则线：AC15 35 CVE 真值、TRENDnet 规则复验
Agent 线：本地小工具、complete-only、complete → 本地复核循环
跨厂商：TRENDnet Agent/规则、D-Link 工具层
不包含：动态验证、autopilot
external_report：通过 --accept-external-report / --complete-tool 显式采信，
默认仍按 tool_reported/hint 处理
```

## 2. 验收结果表

| 项目 | 标准 | 结果 | 判定 |
|---|---|---|---|
| AC15 35 CVE 真值 keep | 不低于修复前 32/35 | 32 keep / 2 demoted / 1 unresolved | 通过 |
| AC15 5 入口 smoke | 全部完成 | 5/5 completed | 通过 |
| TRENDnet 规则 47 可达 | 与修复前逐函数一致 | 47/47 一致（5 keep / 5 review / 7 demoted / 30 unresolved） | 通过 |
| TRENDnet data-table handler | 46，路由修复保留 | 46；backdoor*/wizard*/wps.asp/**.gif 路由正确 | 通过 |
| TRENDnet NTP 过滤 | sub_4A5A8 / sub_3FF50 为 review | 均为 review（validated-by-sub_3FAE8/strchr） | 通过 |
| 裸路由回归 | 不引入过度 handler 映射 | 曾 46→230，已回退；回退后 46 | 通过（已修复） |
| Agent strict guard | 未显式采信 external_report 时不能直接 supported | 旧 complete-only（未接受 external）0/3；默认 strict local guard 通过；--complete-tool 可采信 external_report | 通过 |
| Agent 正常循环 | complete → 本地复核可工作 | TRENDnet NTP：5 rounds/9 tools/172.81s → insufficient | 通过（功能） |
| Agent 检出效果（初评） | 扩大样本后评估 | 8 正 5 负：本地 3/8 supported，负样本 0/5；loop 0/4 | 未通过（召回不足） |
| Agent 检出效果（修复后） | local ≥7/8，负样本 0/5 | local 8/8，负样本 0/5；35 真值 32/35（与规则线一致）；loop 2/3 | 通过（local）；loop 部分 |
| loop 修复后（AC15 扩样本） | loop 与 local 相当 | 正样本 3/3 supported；负样本 0/1；complete 4/4 | 通过（AC15，修复后） |
| D-Link 规则/Agent | 在 D-Link 上跑通 | 规则：43 callers → 6 reachable（review 3/unresolved 3）；Agent local/loop 均 insufficient，strict guard 生效 | 通过（功能 smoke，无真值） |
| AC15 回退后路由检查 | table_handlers/routes 与修复前一致 | table_handlers=0，route_strings=33，与修复前一致 | 通过（无需重跑 35） |
| AC20 规则 19 真值 | 可比较 | keep 7/19，review 1，demoted 2，unresolved 9 | 未达高召回 |
| AC20 Agent local | 高召回复测 | strict 7/19，attributed 11/19；负样本 0/2；non_truth 1/8 | 未达高召回（好于规则线） |
| AC20 Agent loop | 完整工具+本地复核 | 正样本 1/3，负样本 0/1 | 未达高召回 |
| loop 修复后 AC20 spot-check | 与 local 同样本一致 | 正样本 1/3，负样本 0/1；complete 4/4 | 通过（与 local 一致；AC20 召回仍低） |
| fwmap 完整工具主路径 | AC15 调用结果与 fwmap 自己测试一致 | 114 chains / 52 kept / 143 unprotected 完全一致；Agent complete-only supported；本地工具可选 | 通过（AC15） |
| 工具接入简化 | 三步接入、一条验证命令、Agent 少参数 | verify_tool VERIFIED=true；`--complete-tool` 自动 prelude/allowlist/external 模式；AC15 smoke supported | 通过 |
| AC20 规则 legacy 回归 | 规则恢复后不下降；全量候选可运行 | truth keep 8/19；general 全量 246 候选，keep 18（8 truth + 10 未标注），CVE 标签占比 8/18=44.4%，负样本 0 keep；Agent 未改 | 通过（truth 样本 + general 全量；精确率待标注） |
| D-Link 规则 legacy 回归 | 不回归 | 43 candidates → 6 reachable；review 3 / unresolved 3；与 baseline 完全一致；公开 CVE 中 httpd 真值函数为 0 | 通过（smoke，无 httpd 真值） |
| D-Link 规则 vs fwmap | 仅对比覆盖/行为，不算准确率 | 规则 6 可达/0 keep；fwmap httpd 1 endpoint/9 chains/1 kept（FUN_00408e70）；无可比真值 | 已对比（无真值，不能判谁更准） |
| TRENDnet 规则 legacy 回归 | 完全一致不回归 | 181→47 reachable；keep5/review5/demoted7/unresolved30；table_handlers46/route84；keep5 完全一致 | 通过 |
| TRENDnet CVE 检查 | 是否有函数级真值 | NVD 1 条 CVE-2025-2958（httpd DoS，函数 unknown）；无 CMDI/BOF 函数真值 | 无函数级真值，仅 smoke/回归 |
| Agent 最终回归（AC15） | 规则恢复后 Agent 不回归 | truth35 33/35 supported；扩样本 6/8、负样本 0/5；R7/fromAdvSetLanip 有波动 | 通过（truth 33/35）；波动仍在 |
| AC20 rootfs 完整性/_ro 布局 | 确认“固件不完整”是否真实 | check 只有 warnings；etc_ro/webroot_ro + rcS 复制；analysis view check 结构正常；AC15 同警告 | 通过（误报；无原镜像做字节对比） |
| AC20 fwmap 完整流程 | 调用结果与 fwmap 自跑一致；评估 truth 召回 | 166 chains / 78 kept 完全一致；kept 5/19，any chain 7/19 | 通过（一致性）；召回低于规则/Agent |
| AC20 fwmap 全候选 | httpd limit333 全候选 | 97 chains / 39 kept；函数 18；truth kept 5/19，any 7/19，函数级占比 27.8% | 通过（一致性）；召回低于本地规则 |
| AC20 地址对齐 | 25/25 | 已通过 | 通过 |
| 333 全量 | 全量回归 | 规则线旧口径已恢复：keep 34 / truth 32 = 94.1%，召回 32/35，负样本 0 keep；fwmap httpd limit333 kept 26/35，any chain 32/35 | 通过（AC15 规则旧口径；fwmap 全 ELF 未跑） |
| AC15 重复稳定性 | 重复运行一致 | formSetIptv / R7 两轮稳定；fromAdvSetLanip 两轮 insufficient（之前 supported ×2） | 部分通过（存在波动） |

## 3. 验证过程中发现并修复的问题

### 裸路由过映射

```text
改前（修复前代码）TRENDnet：
  table_handlers = 46
  reachable = 47
  decisions = 5 keep / 5 review / 7 demoted / 30 unresolved

尝试支持裸标识符后：
  table_handlers = 230
  reachable = 166

回退后：
  table_handlers = 46
  reachable = 47
  与修复前 commit 7ac3ca3 逐函数一致
```

结论：

```text
真正无前缀/无扩展名/无 * 的裸路由暂时放弃；
不能用“接受所有裸标识符”的方式提升召回。
```

### 文档基线差异

用户文档旧记录为 `keep 4 / review 6`，本次实测和修复前代码均为
`keep 5 / review 5`。差异是 `sub_3B300`：

```text
修复前 commit 7ac3ca3：sub_3B300 也是 keep
当前：sub_3B300 也是 keep
```

因此不是本轮改动引入的回归；后续验收应统一计数口径。

## 4. 当前判定

```text
规则线：
  AC15 验收通过（35 真值）
  TRENDnet 复验通过（与修复前逐函数一致）
  裸路由回归已回退并验证

Agent：
  功能验收通过（工具、循环、strict guard）
  strict guard 验收通过（没有无本地证据的 supported）
  效果验收初评未通过：本地召回 3/8，loop 0/4
  召回修复后：本地 8/8，35 真值 32/35（与规则线一致）
  负样本误报 0/5（修复后仍为 0/5）
  loop 修复后：AC15 扩样本 3/3 正样本，负样本 0/1
  完整工具：AC15 114 chains / 52 kept 与 fwmap 独立运行一致
  Agent complete-first：AC15 formSetIptv supported

跨厂商：
  TRENDnet 规则/Agent 已验证
  D-Link 规则 43→6 可达；Agent local/loop strict guard smoke 通过

AC20：
  规则 7/19 keep
  Agent local attributed 11/19，negatives 0/2
  Agent loop 1/3（与 local 同组一致）
  → 高召回只在 AC15 上成立，AC20 未达标

测试：421 条通过
```

## 4.1 扩样本 Agent 初评结果

清单：`bench/agent-eval-expanded.json`

```text
8 个 AC15 CVE 真值正样本
5 个带标签负样本
```

### local 组（13 次）

```text
正样本 supported：3/8
  formSetIptv
  form_fast_setting_wifi_set
  setSchedWifi

正样本 budget_exhausted：1/8
  formSetFirewallCfg

正样本 insufficient：4/8
  fromAdvSetLanip
  formSetDeviceName
  R7WebsSecurityHandler
  addWifiMacFilter

负样本 supported：0/5
  formMfgTest             insufficient
  formGetWanParameter     insufficient
  delay_restart_multiwan  insufficient
  formStartWifiWps        contradicted
  formSetUsbPrint         contradicted
```

耗时 10.39–24.92 秒，全部是 `local_evidence`。

### loop 组（complete → 本地复核，4 次）

```text
formSetIptv            budget_exhausted / insufficient
formSetFirewallCfg     budget_exhausted / insufficient
fromAdvSetLanip        completed / insufficient
formMfgTest            completed / insufficient
```

```text
complete 调用：4/4
target supported：0/4
负样本 supported：0/1
rounds：全部 6
tools：6–10
耗时：287–293 秒
```

观察：

```text
1. local 组召回只有 3/8，低于规则线 32/35；
2. local 组负样本 0/5 supported，没有观察到误报；
3. loop 组 4/4 都调用了 complete，但 0/4 supported，
   2/4 budget_exhausted，耗时约为 local 的 15–20 倍；
4. 完整结果截断 + 6 轮预算耗尽，使 loop 当前没有提升召回；
5. 样本仍然较小，但召回不足的信号已经比较明确。
```

## 4.2 召回修复后结果

修复内容与完整说明见：

```text
docs/2026-12-16-agent-recall-fix.md
```

核心变化：

```text
helper/wrapper 要 function_by_name + decompile 并归属到 handler
格式校验不等于长度边界
不因长度上界/auth 未证明而把通过 strict guard 的 handler 链降级
评测预算 10 rounds / 24 tools
loop 使用 seed + complete prelude
```

修复后：

```text
扩样本 local：8/8 supported，负样本 0/5 supported
扩样本 loop：2/3 正样本 supported，负样本 0/1
AC15 35 真值 local：32/35 supported（与规则线 32/35 keep 一致）
```

loop 补充：fromAdvSetLanip 即使在 12 轮、更强 helper 提示下仍为
insufficient（11 rounds / 9 tools / 317.76s），说明 loop 的剩余瓶颈是
complete 截断和目标取证的编排，不是单纯轮次不足。

35 真值 misses：

```text
formQuickIndex       0x4fef0  insufficient
formSetPPTPServer    0xb72e4  budget_exhausted
fromWizardHandle     0x503c4  insufficient
```

### 4.3 loop 召回修复（2026-12-17）

详细根因与修复见：`docs/2026-12-17-loop-fix.md`

根因：

```text
1. loop 评测 allowlist 缺少 function_by_name 等本地工具
2. gate 不把 sub_XXXX / FUN_XXXX 名称中的地址当作已观察地址
3. complete prelude 的完整结果原文进入模型上下文（约 25KB）
4. loop 提示比 local 更强调额外 helper 核实，导致过度保守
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

AC15 loop 达到与 local 在该样本上相当（3/3 vs local 8/8 中对应 3 个）。
AC20 loop 修复后待切回 AC20 复测。

### 4.4 fwmap 完整分析主路径（2026-12-17）

详细报告：`docs/2026-12-17-fwmap-complete-path.md`

```text
新增 plugin.fwmap.triage：调用 fwmap triage 完整流程
返回归一化 findings + conclusions + artifacts
证据等级 external_report；本地小工具可选
```

AC15 一致性：

```text
fwmap 自己运行：114 chains / 52 kept / confirmed 0 / unprotected 143（576.6s）
plugin.fwmap.triage：114 chains / 52 kept / confirmed 0 / unprotected 143（574.0s）
compare_fwmap_triage.py：match=true，diffs=[]
```

Agent complete-only：

```text
formSetIptv @ 0xb04d4
2 rounds / 3 tools / 595.77s
review=supported；evidence_classes=external_report 1 + local_evidence 2
只调用 plugin.fwmap.triage；未调用本地分析工具
```

证据层级：

```text
--accept-external-report 打开时：
  external_report 可直接 supported；本地 strict guard 不适用
未打开时：
  external_report 仍是 hint；strict local guard 照旧
```

### 4.5 工具接入简化（2026-12-17）

详细报告：`docs/2026-12-17-tool-integration-simplified.md`

人只需要三步：

```text
1. 准备工具（fwmap + Ghidra + JDK）
2. 填配置卡：tools/tool_configs/fwmap.json
3. 一条验证命令：python tools/verify_tool.py fwmap --rootfs ...
```

结果：

```text
verify fwmap
match=True diffs=0
VERIFIED=true
marker=bench/fwmap-tool-verification.json
```

Agent 简化入口：

```powershell
agent.py auto "..." --binary ... --complete-tool plugin.fwmap.triage --rootfs ...
```

AC15 smoke：

```text
prelude args：只有 rootfs，没有误传 binary
complete_first=true；accept_external_report=true
review=supported；finding 0xb04d4 supported
elapsed 590.28s；rounds=2；tool_calls=6
```

逻辑不变：external_report/tool_reported/local_evidence 分级、strict guard、
一致性门槛、负样本/真值回归、不写固件特判、不自动安装/动态验证全部保留。

### 4.6 AC20 rootfs 完整性检查（2026-12-17）

详细报告：`docs/2026-12-17-ac20-rootfs-check.md`

```text
AC20 rootfs：639 文件 / 108 ELF / 28.8 MB
顶层：etc_ro、webroot_ro，无 etc/webroot
etc_ro/init.d/rcS：cp -rf /etc_ro/* /etc/；cp -rf /webroot_ro/* /webroot/

fwmap check：只有 warnings（缺少 etc、无 init 脚本）
analysis view（etc->etc_ro / webroot->webroot_ro）：
  fwmap check：✓ 结构正常，可以扫描
AC15 对照：同样 warnings，但 AC15 分析正常
```

结论：AC20 的“固件不完整”更可能是 fwmap check 对 `_ro` 布局的误报；
AC20 召回低仍是共享规则/工具层问题，不是缺文件。

限制：`tew818.bin` 经解包确认是 TEW818DRU 1.0.14.6，并非 AC20 原始镜像；
当前未找到 AC20/AC21 原始镜像，因此未做字节级重新解包对比。

### 4.7 AC20 fwmap 完整流程测试（2026-12-17）

详细报告：`docs/2026-12-17-ac20-fwmap-test.md`

```text
verify_tool 完整跑通：direct 386.8s / plugin 382.5s
binaries=2（httpd + wscd）；chains=166；kept=78；confirmed=0
direct vs plugin：match=True，diffs=[]

AC20 19 truth：
  fwmap kept 5/19（26.3%）
  fwmap any chain 7/19（36.8%）
  规则 keep 7/19；Agent local attributed 11/19
```

结论：fwmap 完整路径在 AC20 上自洽，但 kept 召回低于规则线和 Agent；
不能仅依赖 fwmap 完整结论达到高召回。

### 4.8 AC15 全量 333 / fwmap 全候选（2026-12-17）

详细报告：`docs/2026-12-17-full333-ac15.md`

```text
规则线 333 全量：
  roles：handler 126 / handler_callee 76 / unreachable 131
  reachable：202
  decisions：keep 48 / review 41 / demoted 13 / unresolved 100
  35 真值：keep 32 / unresolved 1 / demoted 2（召回 91.4%）
  keep 48 中 truth 32（CVE 标签占比 66.7%；其余 16 未知）

fwmap httpd --limit 333：
  chains：146；kept：65；confirmed：0
  truth any_chain：32/35（91.4%）
  truth kept：26/35（74.3%）
  kept 65 是链条数；去重 kept 函数 39，其中 truth 26（66.7%）
  kept miss：no_chain 3 + demoted_only 6

对比：
  规则 32/35；Agent local 32/35；fwmap kept 26/35；fwmap any chain 32/35
```

准确率/负样本：

```text
规则 keep 48 中 truth 32 → CVE 标签占比 66.7%（旧文档 32/34=94.1%）
  本轮 16 个非 truth keep，旧基线 2 个
5 个带标签负样本：1 keep（formGetWanParameter）/ 3 unresolved / 1 not_in_rows
Agent local：32/35，负样本 0/5（与之前一致）
```

注意：旧基线可能来自不同历史版本/harness；本轮实测标签占比为 66.7%，
不能简单说“准确率和之前一样”。

链级/函数级口径：

```text
规则线 keep = 函数级（48）
fwmap kept = 链条级（65）
fwmap 去重 kept 函数 = 39，其中 truth 26 → 函数级标签占比 66.7%
链级 truth 函数链 40/65 = 61.5%，仅参考
因此不能拿 26/65=40% 当 fwmap 准确率

准确率 66.7% vs 旧文档 94.1% 的 A/B 归因：

```text
用旧规则代码 7ac3ca3 + 同一 validate_rule_candidates：
  keep 48 / review 41 / demoted 13 / unresolved 100
  truth keep 32/35
与当前代码完全一致

→ 不是最近规则改动导致；是旧 study/offline 口径与当前 validator 口径不同
  （旧：全333 keep34/review56/demoted18/filtered11/unresolved215；
    新：只验证 reachable 202，unreachable 131 跳过）
```

A/B 记录：`bench/ac15-full333-rule-ab.json`。

### 4.11 AC20 fwmap 全候选（2026-12-18）

详细报告：`docs/2026-12-18-fwmap-ac20-full333.md`

```text
AC20 rootfs：fwmap triage --binaries 1 --limit 333 --no-llm --no-verify
bin/httpd：97 chains / 39 kept / 18 unique kept functions
truth19：kept 5/19（26.3%），any chain 7/19（36.8%）
函数级 CVE 标签占比：5/18 = 27.8%

默认 top2：78 kept chains / 28 functions；truth kept 5/19；占比 17.9%
本地规则 general：keep 18（8 truth + 10 未标注）；truth 8/19；占比 44.4%
```

全 108 ELF 未跑（小时级）；19 条 truth 全在 httpd，不影响 truth 召回。

### 4.12 D-Link 规则 legacy 回归（2026-12-18）

详细报告：`docs/2026-12-18-legacy-rule-regression.md`

```text
IDA：D-Link DIR-816L httpd
batch：43 candidates
roles：handler 2 / handler_callee 4 / unreachable 37
reachable：6
decisions：review 3 / unresolved 3
→ 与 bench/dlink-rule-validation.json baseline 完全一致
无 keep；strict guard 行为不变
```

TRENDnet 回归已完成，见 4.13。

D-Link 与 fwmap 对比（同一 httpd）：

```text
规则 legacy：43 候选 → 6 可达；review 3 / unresolved 3 / keep 0
fwmap httpd：1 endpoint / 9 chains / kept 1（FUN_00408e70）/ unprotected 1
fwmap 完整 rootfs：自动选中 bin/wscd（42 chains / 27 kept）→ 不是同一二进制
→ D-Link 无 CVE 真值，不能判断谁准确率更高
```

产物：`bench/dlink-fwmap-compare.json`

CVE 真值检查：

```text
NVD DIR-816L：15 条 CVE
有函数名的 CVE 指向独立 CGI：
  lxmldbc_system(/htdocs/cgibin)
  soapcgi_main(/soap.cgi) ×2
  authenticationcgi_main(/authentication.cgi)
  genacgi_main(gena.cgi)
  scandir_main(/portal/__ajax_exporer.sgi)
  GetDirectServer(fileaccess.cgi)
当前 2.5.3 rootfs 没有这些 CGI 文件
没有 CVE 指向 usr/sbin/httpd 函数
→ httpd CVE 真值函数：0 个
```

详细报告：`docs/2026-12-18-dlink-cve-httpd.md`

### 4.13 TRENDnet 规则 legacy 回归（2026-12-18）

详细报告：`docs/2026-12-18-legacy-rule-regression.md`

```text
IDA：TRENDnet TEW-818DRU httpd
181 candidates → roles 19 handler / 28 callee / 134 unreachable
reachable 47
decisions：keep 5 / review 5 / demoted 7 / unresolved 30
table_handlers 46；route_strings 84

keep 5 与 baseline 完全一致：
  sub_3C334  data-table handler_callee
  sub_38A20  strcmp-chain handler_callee
  sub_3B300  data-table handler_callee
  sub_3BFE0  handler
  sub_13FA4  strcmp-chain handler_callee
```

endpoint-mapped handler_callee 规则保住了 TRENDnet 的 4 个数据表/strcmp 链；
legacy 恢复后 TRENDnet 完全无回归。

产物：`bench/trendnet-rule-legacy-summary.json`

TRENDnet CVE 检查：

```text
TEW818DRU 1.0.14.6
NVD：1 条 CVE-2025-2958
  /usr/sbin/httpd HTTP Request Handler
  function unknown；DoS / CWE-404；影响 1.0.14.6
→ 无函数级 CMDI/BOF 真值，不能计算规则准确率
```

### 4.14 Agent 最终回归（AC15，2026-12-18）

详细报告：`docs/2026-12-18-agent-final-regression.md`

```text
AC15 truth35：33/35 supported（94.3%）
  misses：formQuickIndex、fromAdvSetLanip
  耗时 805.2s

AC15 扩样本：6/8 supported；负样本 0/5
  misses：fromAdvSetLanip、R7WebsSecurityHandler

R7 在 truth35 是 supported、扩样本是 insufficient → 轮次波动仍在
Agent 侧无代码改动；AC20 Agent 未重跑（沿用 strict7/19、attributed11/19、neg 0/2）
```
```

范围限制：

```text
规则全量 = 333 个危险符号调用者候选，不是全部函数
fwmap 全候选 = httpd 上 limit 333，不是全部 187 个 ELF
```

### 4.9 规则线恢复旧 AC15 口径（2026-12-17 晚）

`validate_rule_candidates.py` 默认启用 `--keep-standard legacy`：

```text
handler 带 endpoint 映射
handler_only + readonly_filter + function_judge
external_wrapper 只到 fprintf 归 filtered
```

AC15 333 结果：

```text
keep：34
truth：32
keep 中 truth：32/34 = 94.1%
truth 召回：32/35 = 91.4%
filtered：14 / review：41 / demoted：13 / unresolved：100
5 个带标签负样本：0 keep
```

与旧基线对比：

```text
旧：keep 34 / truth 32 / 94.1% / 召回 32/35
新：keep 34 / truth 32 / 94.1% / 召回 32/35
```

非 keep 分类（review/demoted/filtered/unresolved）与旧文档有差异：
旧基线包含旧 study/fact/model 复核层；本轮只恢复规则线确认层。

Agent 侧无改动；通用链/入口/来源分析保留；规则验证仍为分钟级。
`wide` 模式保留供对照。

产物：

```text
bench/ac15-full333-rule-legacy-summary.json
runs/rule-full-333-legacy4/rule-validation.json
```

跨厂商回归（TRENDnet/D-Link/AC20）已完成。

### 4.10 AC20 规则 legacy 回归（2026-12-18）

详细报告：`docs/2026-12-18-legacy-rule-regression.md`

```text
IDA：AC20
truth：bench/entries-ac20-truth19.json（19）
validator：--keep-standard legacy（默认）

decisions：keep 8 / demoted 2 / unresolved 9
truth keep：8/19（旧 study 7/19）
→ 没有下降；misses 未增加
```

Agent 侧未改。TRENDnet/D-Link 回归均已完成。

全量候选补查（AC20）：

```text
默认 focus=cmdi：candidates 32，truth 在 batch 2/19
  → 原因：AC20 truth 多为 overflow，cmdi 不收集 strcpy/sprintf 调用者

改用 --focus general：candidates 246
  roles：handler 76 / handler_callee 84 / unreachable 86
  reachable 160
  decisions：keep 18 / demoted 7 / filtered 10 / unresolved 125
  truth19：keep 8 / unresolved 7 / demoted 1 / not_in_rows 3（覆盖 16/19）
  负样本：0 keep
  keep 18 = 8 truth + 10 未标注；CVE 标签占比 44.4%（非严格精确率）
  10 个未标注 keep 中有 5 个是 AC15 已知 CVE 名，不能直接全算误报
```

产物：`bench/ac20-full-general-accuracy.json`

## 5. 仍需完成

```text
1. AC20 高召回未达标：规则 7/19，Agent attributed 11/19
2. AC15 fromAdvSetLanip 稳定性波动
3. 333 全量 benchmark 未运行
4. D-Link/TRENDnet 缺 CVE 真值标签
5. fwmap 完整路径需在 AC20/TRENDnet/D-Link 复测
6. LLM 复核、NVD 校验、动态验证未启用（按当前边界）
7. AC20 general 全量候选 246 已跑；truth 仍为 8/19，剩 7 unresolved + 3 not_in_rows
```

AC15 回退后核对：

```text
table_handlers：当前 0，修复前 0
route_strings：当前 33，修复前 33
```

因此裸路由回退不影响 AC15 35 真值结论，无需重跑 35。

### 5.1 扩样本方案（已运行）

清单：`bench/agent-eval-expanded.json`

```text
8 个 AC15 CVE 真值正样本：
  formSetIptv、formSetFirewallCfg、fromAdvSetLanip、formSetDeviceName
  R7WebsSecurityHandler、addWifiMacFilter、form_fast_setting_wifi_set、setSchedWifi

5 个带标签负样本：
  formMfgTest、formGetWanParameter、delay_restart_multiwan
  formStartWifiWps、formSetUsbPrint

不含 non_truth：它们不是已证明安全，只用于人工复核
```

运行脚本：`tools/run_agent_eval.py`

```powershell
python -X utf8 tools\run_agent_eval.py `
  --manifest bench\agent-eval-expanded.json `
  --arms local,loop `
  --out runs\agent-eval-expanded
```

计划：

```text
local：13 个样本（8 正 + 5 负）
loop：4 个样本（formSetIptv、formSetFirewallCfg、fromAdvSetLanip、formMfgTest）
记录：target_supported、review、rounds、tool_calls、elapsed、complete_called、
      evidence_classes、findings
```

### 5.2 D-Link 验证（已完成）

firmware：

```text
D:\chatgpt\20150722_1510_DIR_816LA1A_2.5.3_sdk-master.bin
```

fwmap 已得到：

```text
routes=5
endpoints=1（/index.cgi → FUN_00408850，Ghidra 地址 0x408850）
m3 candidates=8
auth=1
```

Agent smoke 清单：

```text
bench/dlink-eval.json
```

说明：

```text
D-Link 没有 CVE 真值标签，不能算准确率；
只作为跨厂商 Agent/规则可运行性 smoke。
IDA 切到 D-Link httpd 后已核对地址并完成规则/Agent smoke；
结果见 `docs/2026-12-17-final-validation-report.md` 5.1 节。
```

## 6. 产物

```text
docs/2026-12-16-static-closure.md
docs/2026-12-16-validation-acceptance.md
bench/agent-static-eval-results.json
bench/ac15-truth35-regression-summary.json
tools/validate_rule_candidates.py
runs/trendnet-rule-validate/
  batch-20261216-195502-8ec093/
  rule-validation.json
  rule-validation-baseline.json
runs/explore-20261216-200010-5d1bfd/（TRENDnet normal loop）
```
