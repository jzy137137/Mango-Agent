# Agent 开发状态与验收（2026-12-14）

## 目标

把在线 DeepSeek Agent 做成独立的挖漏主线：模型在受控预算和证据闸门下，
主动调用已有分析工具，完成候选发现、取证、语义判断和结论生成；
不替代规则 keep。

## 已完成

### 1. 工具覆盖（20 个默认只读工具）

```text
IDA 低层：
decompile / decompiler_info / def_use / callers / callees / xrefs
function_by_name / function_at / strings / functions / string_page

已有分析能力：
extract_chains（附 source_classes）
classify_source
entry_role
candidate_queue（分页）
map_endpoints（endpoint_analysis）
auth_profile（auth_catalog）
flow_chains（flow_analysis）
backward_slices（backward_slice）
```

这些工具都是 adapter/wrapper，调用已有模块，不重写分析算法。

### 2. Agent 入口与循环

```text
auto(task, --binary, --objective, --seed, --plan, --allow-mango)
explore / review / batch
```

每轮：

```text
模型提议 → gate 检查 → 执行工具 → 证据账本 → 下一轮
```

每轮最多 4 个工具请求；失败请求不可引用。

### 3. 预算与速度控制

```text
fast       4 轮 / 12 工具
balanced   6 轮 / 16 工具
accurate   8 轮 / 24 工具
maximum   10 轮 / 32 工具
```

- `--time-budget`：预算不足时降档；
- `--plan`：有限动作集路径规划，当前只对 `accurate` 生效；
- Mango：显式 `--allow-mango`，支持 focused/concise 和 partial；
- review/batch objective 已接入并做过验证。

### 4. 运行指标

`state.json` 和报告记录：

```text
elapsed_seconds
time_to_first_evidence_seconds
model_rounds
tool_calls
failed_tool_calls
human_interventions
```

API 模式人工介入为 0。

### 5. 测试

```text
421 tests OK
```

## 已验证的在线结果

### 新工具覆盖

对 `formSetSambaConf @ 0xa5528` 使用 accurate + plan：

```text
status：completed
round：7
tool_calls：17
review：supported
```

模型实际调用了：

```text
map_endpoints
auth_profile
flow_chains
backward_slices
extract_chains
classify_source
entry_role
```

### 4 个 cmdi 真值

单轮：

```text
balanced：4 / 4
accurate + plan：4 / 4
```

重复评估：

```text
balanced：4/4、3/4、2/4、4/4、4/4 → 17/20
accurate + plan：4/4、2/4、3/4 → 9/12
```

### 非真值

```text
balanced：0 / 5 supported
accurate：0 / 5 supported
```

### Mango

```text
完整 cmdi：30 分钟超时，partial 82 条候选
focused + concise + 300s：partial 30 条候选
```

### review / batch

```text
review fast：2 轮 / 5 工具，insufficient_evidence
batch collect-only：72 候选，3 轮 / 8 工具
batch online：2 个候选，1 contradicted + 1 insufficient_evidence
```

## 验收对照

| 验收项 | 状态 |
|---|---|
| 模型主动调用已有工具 | 已完成，在线验证 |
| endpoint/auth/flow/backward 接入 | 已完成 |
| API 模式人工介入为 0 | 已完成（指标） |
| review/batch objective | 已验证 |
| Mango focused/concise/partial | 已验证 |
| 四档 objective + 4 cmdi | 已完成单轮、三轮重复 |
| 误报控制 | pilot 非真值 0/5 |
| 稳定召回 | 全量 35 CVE：balanced 27/35、29/35；escalation 30/35、31/35、32/35，平均 31/35；cmdi 4/4 |
| 真正的全局最优路径 | **未完成**：目前是有限动作集规划 |
| 真正的学习型成本模型 | **未完成**：目前是经验估算/回灌 |
| 与纯规则/人工/纯模型的 A/B | 已完成；纯模型约 1.5s，Agent 约 12s；Agent 不比纯模型快 |
| 规则 keep 不被模型修改 | 保持 |
| 测试/文档 | 421 tests，文档已补 |

## 2026-12-15 Agent 自主发现验收

```text
候选选择覆盖：35/35
负样本选择覆盖：5/5
复核支持：32/35（最新轮，三轮平均 31/35）
cmdi：4/4
非真值误报：0/5
远端提交：8ad4a17
```

## 2026-12-15 扩展负样本

```text
原有 5 个负样本：0/5 supported
新增 20 个 non_truth：1/20 supported，复核为真值 helper
确认误报：0/25
35 CVE 复核：30/35 supported，cmdi 4/4，非真值 0/5
记录：docs/2026-12-15-agent-negative-expanded.md
```

## 2026-12-15 剩余候选全量复核

```text
剩余 273 个已选候选：全部跑完
supported：31
contradicted：31
insufficient_evidence：211
budget_exhausted：22
error：0
串行总耗时：3159.7s，工具调用：3541，6 workers 并发
```

全部 333 个已选候选已有复核记录；35 个 CVE 真值 30/35 supported，扩展负样本 0 个确认误报。

## 2026-12-15 supported 精确率修复

```text
新增 strict supported guard：
  handler + extract_chains + request source + 非自相矛盾摘要
离线回放：
  truth supported 30 → 29（formQuickIndex 无链被拒）
  remaining supported 31 → 2（29 个 helper/unreachable/config/无链被拒）
  预期全量 supported：31（29 truth + 2 独立）
少量 API 抽检：
  formSetIptv → supported
  sub_B00FC → 归因到 handler formSetIptv
  sub_65584 → insufficient_evidence
12 例部分端到端验证：
  truth 5/6 supported；noise 4/6 insufficient，2/6 为预期 pass/归因
  runs/agent-partial-validation.json
35 + 25 正式验证：
  truth 29/35 supported（cmdi 4/4）；25 负样本 0 独立误报
  1 个 non_truth supported 归因到 handler formSetIptv
  runs/agent-strict-validation-60.json
prompt 澄清后复验：
  truth 33/35 supported（cmdi 4/4，overflow 29/31）
  漏报 formQuickIndex / fromAdvSetLanip
  25 负样本 0 独立误报，1 个 helper 归因
  runs/agent-strict-validation-35-r2.json
  runs/agent-strict-validation-neg-r2.json
规则同口径：
  study 2 个候选 388.6s；333 个约 18h，未取得同口径规则结果
  现有规则基线仅 4 cmdi 4/4
独立候选静态复核：
  formDLNAserver 证据较强；formSetParentControlEnable 需动态确认
callsite 地址：
  validate_finish 增加 resolved_function / canonical_address
文档：docs/2026-12-15-agent-precision-guard.md
```
| GitHub | 已推送 b6e3083 |

## 2026-12-15 FirmwareAdapter / profile + fwmap 插件

```text
agent_layer/firmware.py：
  profile 加载 / ELF 架构检测 / sha256 匹配 / generic fallback
  FirmwareProfile / FirmwareAdapter / health()

firmware_profiles/：
  ac15.json（Tenda AC15，ARM 32-bit，sha 匹配）
  ac20.json（Tenda AC20，MIPS 32-bit，sha 匹配）
  generic.json（未知固件 fallback）

firmware_profile()：默认只读工具，返回当前 profile（上下文提示，不是证据）

plugins/fwmap/：
  agent-plugin/1 manifest
  plugin.fwmap.doctor / plugin.fwmap.scan / plugin.fwmap.routes
  结果带 hint_only/provenance，仅作固件线索，不直接决定 supported

本地 smoke：
  AC15 profile health ok；AC20 profile health ok
  fwmap scan AC15：679 files，187 ELF，top bin/httpd ARM 87
  fwmap scan AC20：638 files，108 ELF，top bin/httpd MIPS 87
  agent.py tools 已列出 fwmap 插件工具

文档：docs/2026-12-15-firmware-adapter.md
```

## 2026-12-15 AC20 Agent smoke

```text
IDA 切换到 AC20 httpd（sha 6887f467...），profile=ac20（Tenda/mips）

无 seed discovery：
  6 rounds / 16 tools / insufficient_evidence / findings 0
  candidate_queue 调用失败（模型漏传 focus），其余工具正常

seeded formSetIptv @ 0x486924：
  balanced 首轮 budget_exhausted；escalate 后 completed / insufficient
  链只显示 atoi → sprintf("op=%d")，未见 shell/命令 sink
  entry_role 报告 formSetIptv/注册函数 unreachable

结论：AC20 跨架构链路可跑通，但链/入口证据与 AC15 不同；
后续已补 AC20 自己的 NVD CVE 真值首轮评估。
```

### AC20 smoke 后通用修复

```text
candidate_queue：允许省略 focus/offset/count，缺省使用 task.focus/0/40
entry_chain：兼容无 cast / (int) / 指针形式的注册调用
  websFormDefine("SetIPTVCfg", formSetIptv)
  → AC20 formSetIptv 角色从 unreachable 变为 handler
不写死 AC20，所有固件通用
```

### 修复后 AC20 复验

```text
无 seed discovery：5 rounds / 13 tools，candidate_queue 成功
  review=insufficient_evidence；0 findings

AC20 共享真值小评估：
  20 个 AC15 真值函数名仍可解析 + 2 个共享负样本
  shared_truth supported：12/20
  negative supported：0/2
  注意：AC20 版本 CVE 适用性未验证，不能当作 AC20 真值召回
```

### AC20 自己的 NVD CVE 真值首轮

```text
离线 NVD 查出 20 条 Tenda AC20 CVE
  排除 CVE-2025-9091（shadow 硬编码凭据）
  19 条函数级真值

结果：
  supported：10/19（52.6%）
  negative：0/10 supported（1 contradicted，9 insufficient）

文档：docs/2026-12-15-ac20-truth-eval.md
数据：data/ac20-cve-truth.json / data/ac20-negative-cases.json
```

### 非腾达固件 TRENDnet TEW-818DRU

```text
官方固件下载并解包成功
rootfs：D:\chatgpt\trendnet-tew818dru\squashfs-root
目标：usr/sbin/httpd（ARM 32-bit，sha 42d202b6...）
profile：firmware_profiles/trendnet-tew818dru.json
fwmap scan：638 files / 282 ELF，top sbin/rc 与 usr/sbin/httpd 均 75

已打开该 httpd 并完成无 seed Agent smoke；CVE 真值见下方（NVD 仅 1 条 DoS CVE）。
```

## 2026-12-15 TRENDnet Agent smoke

```text
IDA 已打开 TRENDnet usr/sbin/httpd（sha 42d202b6...）
profile：trendnet-tew818dru / TRENDnet / arm

无 seed smoke：
  rounds 5 / tools 12 / insufficient_evidence / findings 0
  candidate_queue：41 个 cmdi 候选，翻页成功
  entry_role：抽样候选 unreachable
  extract_chains：有链但来源为 config/unknown，不是请求源

离线 NVD 只有 1 条 TEW-818DRU CVE（CVE-2025-2958 DoS），
没有函数级 cmdi/overflow 真值，所以只能做 non-Tenda smoke。
```

## 2026-12-15 fwmap 细功能包装

```text
新增 plugin.fwmap：
  check / knowledge / m2 / m3 / auth
  原有 doctor / scan / routes
  共 8 个工具

当前环境 smoke：
  check(AC20 rootfs)：639 files / 108 ELF / MIPS
  knowledge：2 vendors / 1 lesson
  routes(AC20)：page_derived / 121 routes
  m2(AC20)：33 endpoints
  m3(AC20)：468 functions / 80 candidates
  auth(AC20)：33 endpoints

插件自动发现系统 JDK；结果 hint_only/provenance=fwmap；
不接 fwmap autopilot 裁决。
```

## 2026-12-15 Agent 实际调用 fwmap 工具

```text
TRENDnet run：runs/explore-20261215-211638-660dfa
rounds 5 / tools 16 / insufficient_evidence

Agent 主动调用：
  plugin.fwmap.routes（86 routes）
  plugin.fwmap.m2（82 endpoints）
  plugin.fwmap.m3（253 functions / 141 candidates）
  plugin.fwmap.auth（82 endpoints）

然后回到 local candidate_queue / extract_chains / entry_role 复核。
结果仍未形成 strict supported，仅作 smoke。

Agent 主线边界与验收见 docs/2026-12-15-agent-line.md。
```

### fwmap 上游更新机制

```text
克隆 hhd-yry/fwmap 到 D:\chatgpt\fwmap\fwmap-upstream
插件优先使用 git clone；旧 fwmap-main 保留为 fallback/Ghidra 来源

tools/update_fwmap.py：
  check / fetch / pull --ff-only / doctor / plugin test / routes smoke

已在 upstream clone 上验证：
  routes / m2 / m3 / auth 均可用
  （JDK 25 + 旧 snapshot 的 Ghidra 12.2）
```

### 外部工具发现层（阶段 1）

```text
新增 plugins/toolsearch：
  search / list / describe
  15 个工具能力卡片（fwmap、Ghidra、radare2、Binwalk、EMBA 等）
  离线索引 + 可选 GitHub 公共仓库搜索
  全部 recommendation_only / install_allowed=false
  不下载、不安装、不执行候选工具

已验证：
  离线搜索 fwmap/Ghidra
  capability 过滤
  GitHub 在线搜索 3 条候选（untrusted_external）
  9 条新测试；全量 421 条通过（含阶段 2-4、端到端、onboarding、adapter v2、complete、run compare 及规则通用化测试）

文档：docs/2026-12-16-tool-discovery.md
```

### 工具发现阶段 2：受控验证器

```text
agent_layer/tool_validation.py
tools/validate_tool.py

默认 dry-run；clone/run/dynamic 分别需要显式批准
支持版本 pin、smoke、失败记录、非空目录拒绝、敏感环境变量过滤
7 条新测试；全量 421 条通过
```

### 工具发现阶段 3：插件适配脚手架

```text
agent_layer/plugin_scaffold.py
tools/scaffold_plugin.py

JSON spec → dry-run 预览 → --approve-write 生成 manifest/plugin
命令列表无 shell；{arg} 占位符；超时/失败结构化
生成结果 hint_only + provenance + source commit
6 条新测试；全量 421 条通过
```

### 工具发现阶段 4：证据边界强制

```text
validate_finish 强制：
  supported/contradicted 必须至少引用一条非 hint 本地证据
  只有 plugin.* / hint_only 引用会被拒绝
  strict guard 的 handler/链/请求源要求保持
1 条新测试；全量 421 条通过（含后续端到端/onboarding/adapter v2 测试）
```

### 工具发现端到端 fixture

```text
validate → scaffold → PluginRegistry → hint_only 调用
新增 test_tool_pipeline.py 1 条 + 索引完整性测试 1 条
全量 421 条通过（含后续 onboarding/adapter v2 测试）
```

### 真实候选：Binwalk 完成全流程

```text
候选：binwalk
commit：26713972e3f9f52dc37d4a421c4554b0bd9e82ef
隔离 sandbox：D:\chatgpt\tool-sandbox\binwalk

阶段 2：
  shallow clone + commit pin
  隔离目录安装 Rust 1.100.1
  cargo install --locked，构建约 2m49s
  binwalk --help smoke 通过（v3.1.1）

阶段 3：
  生成 binwalk 插件（list_signatures / scan）
  沙箱测试：list 文本、scan JSON 正常
  审阅后放入 plugins/binwalk
  当前 PluginRegistry 共 13 个工具

边界：
  目录隔离，不是 VM/容器
  插件命令指向当前机器 sandbox 的绝对路径
```

### 日常接入简化：一条命令 + 一次确认

```text
agent_layer/tool_onboarding.py
tools/onboard_tool.py
recipes/binwalk.json
recipes/binwalk-adapter.json

python tools/onboard_tool.py --recipe recipes\binwalk.json
  → 显示计划
  → 交互 y 或 --approve 一次确认
  → clone/reuse + pin + setup + smoke
  → scaffold + PluginRegistry 加载 + 插件最小调用测试
  → 可选 promote
  → 报告

Binwalk 真实一条命令验证：
  validation=smoke_passed
  scaffold=created
  plugin_test=list_signatures ok
  status=ready_for_review

新增 7 条 onboarding 测试；全量 421 条通过（含后续 adapter v2 测试）。
```

### 工具适配协议 v2

```text
公共外壳：ok/provenance/hint_only/evidence_class/content_mode/
          environment/artifacts/limits/result/summary(可选)

detail：
  fwmap m2 返回 25 条 endpoint 明细（uri/handler/address/function/confidence）
  fwmap m3 返回 20 条 candidate 明细（address/sources/sinks/counts）
fwmap auth 返回 25 条端点鉴权明细
  binwalk 已重新生成 v2 envelope
  fwmap complete：plugin.fwmap.run 聚合 routes/m2/m3/auth
    AC15：routes=113, endpoints=184, candidates=8, auth=184
    Agent complete smoke：2 rounds / 3 tools
    Agent detail smoke：5 rounds / 16 tools
    complete elapsed=263.89s，detail elapsed=69.68s（聚合更耗时）
    AC20 complete 直接调用：routes=121, endpoints=33, candidates=80, auth=33

地址对齐：
  fwmap 地址统一 0x 规范化
  tools/check_fwmap_alignment.py 用 IDA function_at 复核
  当前 TRENDnet：25 检查，15 match，0 mismatch，10 unresolved（data/low）
  AC15 复验：25 检查，25 match，0 mismatch，0 unresolved（aligned）
    table 端点通过 handler_name → IDA function_by_name 回退对齐
  AC20 复验：25 检查，25 match，0 mismatch，0 unresolved（aligned）

complete：
  scaffold/onboarding 支持 mode=complete、summary 可选、summary_field、
  environment、artifacts、limits；一个 run 工具
  已用 fixture 验证完整的 absorbable envelope

环境/preflight：
  recipe.environment + recipe.preflight；preflight 在 clone 前执行，失败即停

证据等级：
  evidence ledger 标注 local_evidence / tool_reported
  实质性结论仍必须引用非 hint 本地证据；strict guard 不变

新增测试：
  fwmap detail 4、alignment 5、evidence classes 3、
  scaffold complete 3、onboarding preflight/complete 3
  fwmap complete 4
  run compare 2
全量 421 条通过。
```

### AC15 上 Agent 消费 fwmap 明细

```text
run：runs/explore-20261216-152814-8b8490
objective balanced / completed / insufficient_evidence
调用：
  plugin.fwmap.m2（明细）
  candidate_queue
  extract_chains / entry_role / decompile
模型能读取 m2 端点明细并转回本地函数复核。
```

### 规则线通用化修复（用户接入 fwmap 通用思路后）

```text
TAINT_RETURNERS 补全：
  strcpy/strncpy/strcat/strncat/sprintf/vsprintf/memcpy/memmove 等
  返回目标/参数指针的函数；snprintf 不加入（返回长度）

validator 泛化：
  不限制 sub_/FUN_ 命名
  支持 0/1/false/true 布尔返回
  单内容检查 + 布尔返回也可识别
  仍只进 review，不 demote

裸路由：
  尝试支持裸标识符后 TRENDnet 数据表 46→230 过映射
  已回退；保留 /、扩展名、前缀、* 的精确路由形状

测试：421 条通过
文档：docs/2026-12-16-rule-generality-fixes.md
说明：benchmark 已移植到 `bench/`；完整静态收尾见 docs/2026-12-16-static-closure.md

AC15 定向 study（无模型）：
  formSetIptv 0xb04d4：keep 2/2
  formSetFirewallCfg 0xac678：keep 1/4（demoted 3）
  fromAdvSetLanip 0x5317c：keep 1/20（demoted 19）
  → 3 个真值函数仍保留 keep 链，规则线可运行
```

### 静态分析收尾（2026-12-16）

```text
规则线 AC15 35 CVE 真值回归：
  35 entries completed
  keep 32 / demoted 2 / unresolved 1 / review 0
  与修复前基线一致（32/2/1）
  非 keep：formQuickIndex、formSetSafeWanWebMan、fromWizardHandle

Agent 静态对比（3 正 + 1 负）：
  本地小工具：真值 supported 2/3，1 个 budget_exhausted，负样本 0/1
  complete-only：4/4 调用 plugin.fwmap.run，0/3 真值 supported，
    全部 insufficient；strict guard 生效
  complete 结果截断，4 个目标中仅 1 个出现在 m2 前 25 端点

Agent 扩样本（8 正 + 5 负）：
  local：正样本 supported 3/8，1 个 budget_exhausted，负样本 0/5
  loop（complete → 本地复核，4 次）：4/4 调用 complete，
    0/4 supported，2/4 budget_exhausted，负样本 0/1
  耗时：local 10–25s；loop 287–293s
  结论：功能/边界通过；召回效果未通过（3/8、0/4）

跨厂商：
  D-Link DIR-816L fwmap complete：completed
    routes=5, endpoints=1, candidates=8, auth=1, dynamic=not_run
  D-Link 规则/Agent 需 IDA 切到该 httpd 后补
  TRENDnet 复验（IDA 切到 TEW-818DRU 后）：
    181 dangerous callers → 47 reachable
    5 keep / 5 review / 7 demoted / 30 unresolved
    与修复前 commit 逐函数一致；table_handlers=46
    sub_4A5A8 / sub_3FF50 进入 review
    发现裸路由过映射（46→230 handlers）并已回退
    AC15 35 真值回归在回退前运行；切回 AC15 后建议复跑确认
  TRENDnet Agent 正常循环：
    complete → 本地复核 sub_4A5A8 NTP
    5 rounds / 9 tools / 172.81s / insufficient_evidence
    NTP 被 sub_3FAE8 过滤，strict guard 拒绝 supported

边界：
  complete = tool_reported；supported 仍需本地证据 + strict guard
  dynamic=not_run；external_report 未启用；autopilot 未接

总计：421 tests OK
完整报告：docs/2026-12-16-static-closure.md
验收表：docs/2026-12-16-validation-acceptance.md
```

### Agent 高召回修复（2026-12-16 晚）

```text
初评 local 3/8 → 修复后 8/8 supported
负样本：0/5 supported（仍无误报）
35 真值 local：32/35 supported（与规则线 32/35 keep 一致）
loop（seed + complete prelude + 本地复核）：2/3 正样本，负样本 0/1

修复：
  helper/wrapper 解析并归属 handler
  格式校验不等于长度边界
  不因长度上界/auth 未证明而降级通过 strict guard 的链
  评测预算 10 rounds / 24 tools
  loop 增加 complete prelude（--prelude-tool/--prelude-args）

测试：421 条通过
文档：docs/2026-12-16-agent-recall-fix.md
35 真值 misses：formQuickIndex、formSetPPTPServer、fromWizardHandle
```

### 最终静态收尾：AC20（2026-12-17）

```text
规则线 19 真值：
  keep 7 / review 1 / demoted 2 / unresolved 9
  → 7/19 keep

Agent local：
  strict 7/19；attributed 11/19（helper 归属 handler）
  带标签负样本 0/2 supported
  non_truth 1/8 supported（form_fast_setting_internet_set，未证明安全）

Agent loop（4 样本）：
  complete 4/4，正样本 1/3 supported，负样本 0/1

结论：
  AC20 明显难于 AC15；高召回未在 AC20 上复现；
  Agent 11/19 好于规则线 7/19，但仍未达高召回。
```

完整报告：docs/2026-12-17-final-validation-report.md

### 最终静态收尾：D-Link（2026-12-17）

```text
规则：43 危险符号调用者 → 6 reachable
      handler 2 / handler_callee 4；review 3 / unresolved 3
Agent：目标 /index.cgi → FUN_00408850（role=handler_callee）
      local：9 rounds / 11 tools / 24.03s → insufficient
      loop： 8 rounds / 13 tools / 181.75s → insufficient（complete 已调用）
无 CVE 真值标签：只验证可运行性与 strict guard，不算召回
```

### AC15 稳定性 spot-check（2026-12-17）

```text
formSetIptv：两轮 supported（4 rounds / 8 tools）
R7WebsSecurityHandler：两轮 supported
fromAdvSetLanip：两轮 insufficient（之前 supported ×2）
→ 32/35 高召回存在波动；fromAdvSetLanip 需要后续解决
```

### loop 召回修复（2026-12-17）

```text
根因：
  loop allowlist 缺 function_by_name 等本地工具
  gate 不认 sub_XXXX/FUN_XXXX 名称里的地址
  complete 结果原文进入模型上下文
  loop 提示比 local 更保守

修复：
  loop allowlist = complete + 完整本地工具集
  gate 解析 sub_/FUN_ 名称地址
  complete 结果在模型上下文压缩为 summary/counts/limits
  loop 提示与 local 的 strict guard 标准对齐

结果：
  AC15 扩样本 loop：3/3 正样本 supported，负样本 0/1
  complete 4/4；耗时 276.85–290.68s
AC20 loop 修复后 spot-check 已补（见下）
```

AC20 loop 修复后 spot-check：

```text
GetParentControlInfo supported
formSetPPTPServer / form_fast_setting_wifi_set insufficient
formGetWanParameter 负样本 insufficient
→ 正样本 1/3，负样本 0/1，complete 4/4
与 AC20 local 同组结果一致；AC20 低召回是 local 无链/helper 问题
```

### fwmap 完整分析主路径（2026-12-17）

```text
plugin.fwmap.triage：一次调用跑 fwmap triage 完整流程
AC15 一致性：114 chains / 52 kept / 143 unprotected
  fwmap 自己运行 576.6s；plugin 574.0s
  compare_fwmap_triage.py：match=true，diffs=[]
Agent complete-only：formSetIptv @ 0xb04d4 supported
  2 rounds / 3 tools / 595.77s；只调用 plugin.fwmap.triage
  external_report；本地小工具可选
--accept-external-report 控制是否允许 external_report 直接 supported
```

### 工具接入简化（2026-12-17）

```text
三步接入：
  1. 准备工具环境
  2. 填配置卡：tools/tool_configs/fwmap.json
  3. python tools/verify_tool.py fwmap --rootfs ...

验证：direct vs plugin match=True diffs=0；VERIFIED=true
marker：bench/fwmap-tool-verification.json

Agent 简化入口：
  agent.py auto "..." --binary ... --complete-tool plugin.fwmap.triage --rootfs ...
  自动 prelude（只传 rootfs）、自动 allowlist、自动 accept_external_report
  AC15 smoke：supported，0xb04d4，590.28s，2 rounds / 6 tools
  Agent 可选地又调用了本地 decompile/extract_chains/entry_role
```

### AC20 rootfs 完整性检查（2026-12-17）

```text
AC20 rootfs：639 文件 / 108 ELF / 28.8 MB；etc_ro + webroot_ro
rcS 启动时 cp -rf /etc_ro/* /etc/、cp -rf /webroot_ro/* /webroot/
fwmap check：只有 warnings（缺 etc、无 init），无 issues
analysis view（etc->etc_ro, webroot->webroot_ro）：
  fwmap check：✓ 结构正常，可以扫描
AC15 对照：同样 warnings，但分析正常
→ “固件不完整”大概率是 check 对 _ro 布局误报；AC20 召回低是工具层问题
tew818.bin 解包确认是 TEW818DRU，并非 AC20 镜像；无原始 AC20 镜像可字节对比
```

### AC20 fwmap 完整流程测试（2026-12-17）

```text
verify_tool 完整跑通：direct 386.8s / plugin 382.5s
binaries=2（httpd + wscd）；chains=166；kept=78；confirmed=0
direct vs plugin：match=True，diffs=[]

AC20 19 truth：
  fwmap kept 5/19（26.3%）
  any chain 7/19（36.8%）
  规则 keep 7/19；Agent local attributed 11/19
AC15 对照：fwmap kept 23/35（65.7%），本地 32/35
→ fwmap 完整路径自洽，但 kept 召回低于本地；不能只依赖 fwmap 达成高召回
```

### AC15 全量 333 / fwmap 全候选（2026-12-17）

```text
规则线 333：reachable 202；keep 48 / review 41 / demoted 13 / unresolved 100
35 真值 keep 32/35（91.4%）；keep 48 中 truth 32
fwmap httpd --limit 333：chains 146 / kept 65
  truth any_chain 32/35（91.4%）；truth kept 26/35（74.3%）
对比：规则 32/35 = Agent 32/35 > fwmap kept 26/35；fwmap any chain 32/35
限制：规则全量=333 候选；fwmap 全量=httpd limit333，非全部 187 ELF
准确率：规则 keep 48/truth 32（66.7%，旧文档 94.1%）；5 负样本规则 1 keep、Agent 0/5
口径：fwmap kept 65 是链条数，去重函数 39；truth 函数 26 → 66.7%；不能算 26/65
归因：旧代码 7ac3ca3 在同一 validator 下也是 keep 48/truth 32；94.1%→66.7% 是 harness 口径差异
```

### 规则线恢复旧 AC15 口径（2026-12-17 晚）

```text
validate_rule_candidates 默认 --keep-standard legacy
  handler endpoint + handler_only + readonly_filter + function_judge
  external_wrapper 只到 fprintf 的链归 filtered

AC15 333：
  keep 34 / truth 32 → 94.1%
  truth 召回 32/35
  filtered 14 / review 41 / demoted 13 / unresolved 100
  5 个带标签负样本：0 keep
Agent 未改；通用链/入口/来源能力保留；规则验证仍分钟级
```

### 跨厂商回归（2026-12-18）

```text
IDA：AC20
AC20 truth19：legacy validator keep 8/19（旧 study 7/19）；misses 未增加
→ 规则恢复后 AC20 不回归（反而 +1）
全量候选：默认 cmdi focus 仅 32（truth 2/19）；--focus general 后 246 候选，truth 覆盖 16/19，keep 8/19
全量 keep 18（8 truth + 10 未标注）；CVE 标签占比 44.4%；负样本 0 keep
AC20 fwmap 全候选：httpd limit333，97 chains/39 kept/18 函数；truth kept 5/19，占比 27.8%
D-Link 规则 legacy 回归：43→6 reachable；review3/unresolved3；与 baseline 一致
D-Link vs fwmap httpd：规则 0 keep；fwmap 9 chains/1 kept；可达 6 vs endpoint 1；无真值
D-Link CVE：NVD 15 条，httpd 真值函数 0；函数名在 cgibin/soap/gena/authentication 等 CGI
TRENDnet 规则 legacy：47 reachable；keep5 完全一致；table46/route84 不变
TRENDnet CVE：NVD 1 条 CVE-2025-2958（httpd DoS，函数 unknown）；无函数级真值
Agent 最终回归（AC15）：truth35 33/35；扩样本 6/8、负样本 0/5；仍存在波动
TRENDnet / D-Link：待 IDA 切换后补跑
```

### Agent 调用 binwalk 插件

```text
balanced run：runs/explore-20261216-130343-d9f290
  completed / insufficient_evidence
  Agent 调用 plugin.binwalk.scan
  再加本地 extract_chains / entry_role 旁证
  总结：ELF 32-bit MIPS little-endian，未发现嵌入签名
  不报告漏洞结论，不安装工具

fast 两次：budget_exhausted（stability guard + 轮次限制）
```

### Agent 工具发现 smoke

```text
AC20 上两次工具发现任务：
  run 1：budget_exhausted（连续 describe 4 个工具）
  run 2：completed，调用 search/list/describe

模型推荐：
  fwmap 首选（已集成、固件 source_sink/chain）
  Ghidra 备选
  Semgrep/CodeQL/Joern 依赖源码，不优先
  没有安装工具

当前工具发现复用普通漏洞分析循环，最终 review 为 insufficient_evidence，
推荐结论写在 summary；后续可做独立 discovery 模式。
```

### 插件自主调用

```text
通用提示词加入“插件结果是 hint，不点名也可用于固件级发现”

TRENDnet run：runs/explore-20261215-212424-ce77ca
  6 rounds / 14 tools / insufficient_evidence
  模型自主调用 plugin.fwmap.routes、plugin.fwmap.m2
  再回到 extract_chains / entry_role / classify_source 复核

测试：311 条通过
```

### AC15 小回归（插件扩展后）

```text
5 个 AC15 样本，balanced + escalation

首轮：2/5 supported（formSetIptv、formSetFirewallCfg）
重跑 2 个 miss：
  formSetDeviceName supported
  R7WebsSecurityHandler supported

实际：4/5 可复现支持；fromAdvSetLanip 仍是已知 insufficient
这 5 个 run 没有调用 fwmap 插件，因此不是插件提示词挤占预算导致。
```

### AC20 小回归（插件扩展后）

```text
5 个 AC20 样本：2/5 supported（GetParentControlInfo、setSchedWifi）
formSetRebootTimer：首轮 contradicted；重跑 contradicted / insufficient
  → 对模型采样和边界判断敏感；此前 AC20 自有评估中曾 supported
TendaTelnet / formSetPPTPServer：insufficient（与基线一致）

提示词收口：插件描述与固件级发现提示只在 discovery 模式注入；
seeded 分析不再被插件列表干扰。测试覆盖两种模式。
```

## 当前结论

```text
功能闭环已经完成；
工具覆盖和主动调用已有在线证据；
速度和人工介入已有指标；
但召回稳定性、真值对照和最终规则合流仍未达标。
```

当前默认策略：

```text
balanced，无 plan，不开 Mango
high-value：accurate + plan
Mango：仅显式 --allow-mango
```

## 下一步

1. 重复 4+5，至少 5 次，分析 `formSetIptv` 漏报；
2. 固定温度/重试/停止策略，降低运行方差；
3. 做纯规则 vs Agent 同批对照；
4. 评估 agent findings 是否需要进入 rule keep；
5. 最后推 GitHub。
