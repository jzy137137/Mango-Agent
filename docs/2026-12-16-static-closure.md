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
  支持 telnet/backdoor/upgrade；继续排除 MIME 与非路由字符串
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

结论：本轮 TAINT_RETURNERS / validator / 裸路由通用化修复
没有改变 AC15 35 CVE 真值的 keep 覆盖（32/35）。
完整摘要已保存为 `bench/ac15-truth35-regression-summary.json`。

注意：这是 35 个真值入口，不是 333 全量；完整 333 全量未在本轮运行。

### 1.5 TRENDnet

限制：IDA 当前为 AC15，尚未在本轮复跑 TRENDnet。
此前用户规则改动后的记录为：

```text
data-table handler 45 → 46
keep 4 / review 6 / demoted 7 / unresolved 30
NTP 链经 sub_3FAE8 过滤后进入 review
```

本轮通用化修复（TAINT_RETURNERS / validator 泛化 / 裸路由）尚未在
TRENDnet 上复验；需要把 IDA 切回 TRENDnet httpd 后再跑。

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

限制：

```text
规则线和 Agent 尚未在 D-Link 上运行：
  study_pipeline / Agent 需要 IDA 加载该 httpd；
  当前 IDA 仍加载 AC15。
```

这一点需要后续把 IDA 切到 D-Link httpd 后才能补规则/Agent 的跨厂商结果。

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
规则线通用化修复 + 396 测试
AC15 定向规则检查
AC15 5 入口 benchmark smoke
AC15 35 CVE 真值回归：32/35 keep，与修复前基线一致
Agent 本地小工具 vs complete-only 静态对比（3 正 1 负）
非 Tenda/TRENDnet：D-Link DIR-816L fwmap 完整静态流程 completed
工程边界与证据等级确认
```

仍需：

```text
1. 在 IDA 切到 TRENDnet 后复跑规则回归（本轮 IDA 为 AC15）
2. 在 IDA 切到 D-Link httpd 后补 D-Link 的规则/Agent 静态验证
   （fwmap 完整静态流程已验证完成）
3. 评估 complete 模式如何降低截断/选择目标（artifact 或 target-filter）
4. Agent 样本只有 3 正 1 负，后续可扩到更多真值/负样本
5. 333 全量 benchmark 未运行（仅在 35 真值入口上做回归）
```

## 7. 产物

```text
bench/study_benchmark.py
bench/entries-ac15-full.json
bench/entries-ac15-truth35.json
bench/entries-ac15-smoke.json
bench/agent-static-eval-results.json
bench/ac15-truth35-regression-summary.json
tools/summarize_truth_benchmark.py
docs/2026-12-16-static-closure.md
runs/study-bench/ac15-smoke-regression/
runs/study-bench/ac15-truth35-regression/
runs/explore-20261216-*/（Agent eval）
```
