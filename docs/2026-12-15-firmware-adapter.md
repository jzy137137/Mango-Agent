# Agent 核心 + FirmwareAdapter / 固件 profile（2026-12-15）

## 目标

把固件特有的部分从 Agent 核心抽离，形成：

```text
Agent 核心（固件无关）
  + FirmwareAdapter / firmware_profiles（固件适配）
  + 可选外部插件（fwmap 的 profile/scan/routes 能力）
```

不接入 fwmap autopilot 的规则裁决，保持：

```text
模型选工具
证据账本
stability guard
strict supported guard
规则 keep 独立
```

## 新增结构

```text
agent_layer/firmware.py
  加载/检测 firmware profile
  解析 ELF 架构
  FirmwareProfile / FirmwareAdapter
  profile_for_binary() 按 sha256 匹配，否则 generic fallback
  firmware_profile() 工具：返回当前固件 profile（上下文提示，不是证据）

firmware_profiles/
  ac15.json     Tenda AC15，ARM 32-bit，httpd sha256
  ac20.json     Tenda AC20，MIPS 32-bit，httpd sha256
  generic.json  未知固件 fallback

plugins/fwmap/
  manifest.json  agent-plugin/1
  plugin.py      可选 fwmap 外部 adapter
    plugin.fwmap.doctor
    plugin.fwmap.scan
    plugin.fwmap.routes
```

## 接入方式

### Agent 运行时自动带 profile

`start_exploration()` 根据目标 binary 的 SHA256 加载 profile，写入：

```text
state['firmware_profile']
```

并在 `request_packet` 中作为上下文传给模型：

```text
Firmware profile hint: Tenda AC20 (mips)
```

同时明确：

```text
profile 只是上下文/路由提示，不是证据
strict guard 和证据账本不变
```

report.json 也会记录 firmware profile。

Agent 工具注册中新增默认只读工具：

```text
firmware_profile()
```

它返回当前 profile，属于上下文提示，不是 evidence，不参与 strict guard。

### fwmap 作为外部 plugin

通过现有 `plugin_system` manifest 接入：

```text
plugin.fwmap.doctor
plugin.fwmap.scan    rootfs → 目标 ELF、攻击面提示、端点样本
plugin.fwmap.routes  binary → 路由机制/端点线索（--no-llm）
```

插件通过本地 `hhd-yry/fwmap` 源码调用：

```text
FWMAP_SOURCE 可覆盖路径
默认尝试：<chatgpt>/fwmap/fwmap-main
```

插件只返回摘要：

```text
hint_only = true
provenance = fwmap
```

失败会结构化（`ok: false` → plugin 报错 / evidence ok=false），不会伪装成成功。

## 本地 smoke（未调用模型 API）

### profile 检测

```text
AC15 → ac15，ARM 32-bit，sha256 匹配，health ok
AC20 → ac20，MIPS 32-bit，sha256 匹配，health ok
```

### fwmap plugin scan

AC15：

```text
files_seen：679
elf_count：187
top target：bin/httpd，ARM，score 87
endpoints 样本：/cgi-bin/UploadCfg、/cgi-bin/DownloadCfg 等
dangerous：doSystemCmd、execve、popen、sprintf、sscanf、strcat
```

AC20：

```text
files_seen：638
elf_count：108
top target：bin/httpd，MIPS，score 87
endpoints 样本：/cgi-bin/UploadCfg、/cgi-bin/DownloadCfg 等
dangerous：doSystemCmd、execve、popen、sprintf、sscanf、strcat
```

### 插件清单

```text
agent.py tools
→ plugins: fwmap
→ plugin.fwmap.doctor
→ plugin.fwmap.scan
→ plugin.fwmap.routes
```

`doctor` 在当前环境返回 `environment_ok: false`（缺离线 NVD/Ghidra 项），但 `scan` 仍可用；这是有意的结构化降级。

## 与 fwmap 的关系

借鉴：

```text
knowledge.py       厂商/经验分层
discover.py        机制选择 + 验证 + profile 缓存
triage.py          每二进制 profile 自动归纳与校验
plugins.py         外部工具 manifest
```

不接入：

```text
fwmap autopilot 的规则裁决
fwmap 规则 keep
```

## 非腾达固件获取与解包：TRENDnet TEW-818DRU

### 来源与解包

从 TRENDnet 官方支持页下载：

```text
TEW-818DRUv1_(FW1.0.14.0).zip
大小：8,303,741 字节
```

zip 内：

```text
TEW818DRU_v1.0.14.6.bin   8,192,020 字节
```

解包：

```text
hsqs 偏移：0x1c4c90
SquashFS bytes_used：6,336,148
使用 Python PySquashfsImage 提取
```

结果：

```text
D:\chatgpt\trendnet-tew818dru\squashfs-root
files：658
dirs：57
special/skipped：133
```

目标固件：

```text
usr/sbin/httpd
ARM 32-bit
size：409,640
sha256：42d202b6e9a31d115190a60f061459dcb21f73a6b1ebdfbf1040f2a3f46932d4
```

新增 profile：

```text
firmware_profiles/trendnet-tew818dru.json
```

通用解包工具：

```text
tools/extract_squashfs.py
```

依赖可选包：

```text
python -m pip install PySquashfsImage
```

### fwmap scan

```text
files_seen：638
elf_count：282
top targets：
  sbin/rc          ARM score 75
  usr/sbin/httpd   ARM score 75
```

### 当前状态

```text
已下载、已解包、已加 profile、fwmap scan 成功
已在 IDA 打开 TRENDnet httpd 并完成 Agent smoke
尚未做 CVE 真值评估（NVD 只有 1 条 DoS CVE）
```

### TRENDnet Agent smoke（2026-12-15）

IDA：

```text
path：D:\chatgpt\trendnet-tew818dru\squashfs-root\usr\sbin\httpd
sha256：42d202b6e9a31d115190a60f061459dcb21f73a6b1ebdfbf1040f2a3f46932d4
profile：trendnet-tew818dru / TRENDnet / arm
```

运行：

```text
run：runs/explore-20261215-210449-43d200
rounds：5
tool_calls：12
review：insufficient_evidence
findings：0
```

模型行为：

```text
candidate_queue：成功，cmdi 候选 41 个
翻了两页（40 + 1）
抽样复核 sub_3C334 / sub_4821C / sub_4AFD8
entry_role 均报告 unreachable
extract_chains 对 sub_4AFD8 返回 12 条链，
但来源是 config_api / unknown，不是请求源
```

结论：

```text
TRENDnet 的 Agent 工具链能跑通（profile / candidate_queue / entry_role / extract_chains / decompile）
但本轮回合没有找到满足 strict guard 的请求→sink 链
这不代表固件安全，只是当前证据不足
```

### TRENDnet CVE 真值状态

离线 NVD 中只找到 1 条 TEW-818DRU 相关 CVE：

```text
CVE-2025-2958
  /usr/sbin/httpd
  denial of service
  没有具体函数名/cmdi/overflow sink
```

因此 TRENDnet 当前只能做 **non-Tenda smoke**，不能做函数级 CVE 召回评估。
若要跨厂商真值评估，下一步应换一个 NVD 里有明确函数级 CVE 的非腾达固件
（例如 Edimax BR-6478AC 或 ASUS RT-AC68U）。

### Agent 实际调用 fwmap 工具（TRENDnet）

```text
run：runs/explore-20261215-211638-660dfa
rounds：5
tool_calls：16
review：insufficient_evidence
```

模型调用顺序：

```text
plugin.fwmap.routes   86 routes（page_derived）
plugin.fwmap.m2       82 endpoints（strcmp-chain）
plugin.fwmap.m3       253 functions / 141 candidates（flow+induce）
plugin.fwmap.auth     82 endpoints
→ candidate_queue
→ extract_chains / entry_role / function_at
```

这说明 fwmap 工具已经不只是“能单独执行”，而是能在 Agent 决策循环里被主动调用，
结果只作为线索，回到本地证据链复核。

### 不点名插件的自主使用

通用提示词加入“固件级发现可优先使用插件提示、但插件结果只是 hint”后，
不点名 `fwmap`、只要求先做固件级发现的任务也自主调用了：

```text
run：runs/explore-20261215-212424-ce77ca
plugin.fwmap.routes
plugin.fwmap.m2
```

这一步证明插件不是只靠用户点名才可用。

## fwmap 成熟细功能包装（2026-12-15）

在原有 doctor/scan/routes 基础上，新增包装：

```text
plugin.fwmap.check
plugin.fwmap.knowledge
plugin.fwmap.m2
plugin.fwmap.m3
plugin.fwmap.auth
```

当前插件工具共 8 个：

```text
doctor
scan
check
knowledge
routes
m2
m3
auth
```

### 上游版本跟踪

fwmap 现在优先使用可更新的 git clone：

```text
D:\chatgpt\fwmap\fwmap-upstream
commit 0b254eb
```

更新与验证：

```text
tools/update_fwmap.py
docs/2026-12-15-fwmap-update.md
```

旧 snapshot `fwmap-main` 保留为 fallback，并提供本机 Ghidra。

### 自动 JDK 发现

Ghidra 类工具需要 JDK。插件会按以下顺序寻找：

```text
FWMAP_JAVA_HOME
JAVA_HOME
PATH 中 java 所在目录
```

不需要写死某个盘符。

### 实际 smoke 结果

```text
check(AC20 rootfs)
  639 files / 108 ELF / 28.1MB
  架构 MIPS×108

knowledge
  vendors=2（ac15-reference、ac20-reference）
  lessons=1

routes(AC20 httpd)
  mechanism=page_derived
  routes=121

m2(AC20 httpd)
  strategy=strcmp-chain
  endpoints=33

m3(AC20 httpd)
  functions=468
  candidates=80

auth(AC20 httpd)
  endpoints=33
```

所有结果都带：

```text
hint_only = true
provenance = fwmap
```

且不接 fwmap autopilot 裁决。

### 环境注意

`fwmap doctor` 仍可能报告 `JDK MISS`，因为它只检查 fwmap 包内的 `tools/jdk*`；
插件会从系统 `java` / `FWMAP_JAVA_HOME` 自动设置 JDK，因此 m2/m3/auth 在当前环境已经能正常执行。

## AC20 Agent smoke（2026-12-15）

IDA 切换到 AC20 后，确认：

```text
IDA path：D:\chatgpt\ac20-reference\squashfs-root\bin\httpd
sha256：6887f4676af57e8eb74d289d4e1e3d256a615d3ff03bd6bc25b8fa765eb98af7
profile：ac20 / Tenda / mips
```

### 无 seed discovery

```text
run：runs/explore-20261215-202408-ddc1a2
rounds：6
tool_calls：16
review：insufficient_evidence
findings：0
```

模型尝试了：

```text
functions / string_page
candidate_queue（调用失败：模型漏传 focus 参数）
strings / function_by_name / xrefs / callers
decompile / map_endpoints / extract_chains / entry_role
```

`firmware_profile` 为 ac20，插件已加载；本次模型没有调用 fwmap 插件。

### seeded formSetIptv

先用 IDA 解析：

```text
formSetIptv @ 0x486924
```

balanced 首轮 budget_exhausted；escalation 后 completed，但结论：

```text
review：insufficient_evidence
summary：formSetIptv 已注册为 SetIPTVCfg handler，
         在 AC20 的静态链中只看到 int 参数经 atoi 进入 sprintf("op=%d")，
         未见请求值到达 shell/命令执行 sink；
         entry_role 还报告 formSetIptv/注册函数 unreachable。
```

这说明：

```text
AC20 跨架构 Agent 链路能跑通（profile / tools / IDA / guard / report）
但 AC20 的链/入口证据与 AC15 不同：
  - candidate_queue 需要模型正确补 focus 参数
  - AC20 的 entry_role/链引擎结果可能与实际注册关系不一致
  - 没有 AC20 CVE 真值时，不能据此计算准确率
```

因此 AC20 目前只能作为 **同厂商跨架构 smoke**，不能当作跨厂商通用性证明。

## AC20 smoke 暴露问题的通用修复（2026-12-15）

### 1. candidate_queue 参数缺失

旧行为：

```text
模型漏传 focus → 工具直接报 Unknown tool or invalid arguments
```

通用修复：

```text
candidate_queue 的 focus/offset/count 允许省略
focus 缺省使用 task.focus
offset 默认 0，count 默认 40
未知参数仍然拒绝
```

不是针对 AC20：任何固件/任务都复用 task focus，不写死厂商。

### 2. entry_chain 只认 `(int)handler` 注册形式

旧正则只匹配：

```text
(int)formSetIptv
```

AC20 的注册代码是：

```c
websFormDefine("SetIPTVCfg", formSetIptv);
```

没有 `(int)` cast，所以被误判 unreachable。

通用修复：

```text
接受多种 handler 参数形式：
  (int)handler
  (char *)handler / (void *)handler
  register("route", handler)
  register("route", &handler)
  无 cast 的 handler 参数
仍然要求调用者代码里同时出现路由字符串和 handler 引用
```

不是针对 AC20：兼容不同编译器/版本的注册调用风格。

验证：

```text
AC20 上 entry_chain.role(ida, 'formSetIptv')
  → {'role': 'handler', 'via': 'formSetIptv'}
```

## 修复后 AC20 复验（2026-12-15）

### 无 seed discovery

```text
run：runs/explore-20261215-203547-19e3ad
rounds：5
tool_calls：13
review：insufficient_evidence

candidate_queue：成功
  实际参数：focus=cmdi, offset=0, count=40
后续复核：form_fast_setting_internet_set、formAddMacfilterRule、
          formWifiApScan、webCgiGetUploadFile、upgrade
findings：0
```

模型这次能正确翻候选页；未支持是因为 AC20 上这些候选的
`doSystemCmd` 参数多为固定字符串或链未显示请求值到达命令 sink。

### AC20 共享真值小评估

AC20 中仍可解析到 20 个 AC15 真值函数名，另有 2 个现有负样本仍存在：

```text
20 shared_truth + 2 negative
balanced + escalation
workers：6
```

结果：

```text
shared_truth：12/20 supported，8 insufficient
negative：0/2 supported
```

注意：

```text
这些只是“AC15 真值函数名在 AC20 仍可解析”的共享集合；
对应 CVE 是否在 AC20 版本仍成立尚未验证，
所以 12/20 只能作为同厂商跨架构迁移 smoke，不是 AC20 真值召回。
```

结果文件：

```text
runs/agent-ac20-shared-validation.json
data/agent-ac20-shared-cases.json
```

## AC20 自己的 CVE 真值/负样本首轮

见 [ac20-truth-eval.md](2026-12-15-ac20-truth-eval.md)：

```text
离线 NVD 中 Tenda AC20 共 20 条
  排除 CVE-2025-9091（/etc_ro/shadow 硬编码凭据，非函数级漏洞）
  19 个函数级真值

AC20:
  supported：10/19（52.6%）
  negative：0/10 supported（1 contradicted，9 insufficient）
  其中 helper/链定位导致的漏报需要单独复核
```
