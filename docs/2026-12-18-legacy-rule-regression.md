# 规则线恢复旧口径后的跨厂商回归（2026-12-18）

## 1. 已恢复内容

`tools/validate_rule_candidates.py` 默认：

```text
--keep-standard legacy
```

确认层：

```text
handler endpoint 映射
handler_only（排除 handler_callee / 无 endpoint 非 form/from）
readonly_filter（排除只读 getter）
function_judge
external_wrapper 只到 fprintf 归 filtered
```

Agent 侧未改。

### 1.1 对跨厂商 handler_callee 的兼容处理

旧口径不能简单把所有 `handler_callee` 都过滤，否则会误伤 TRENDnet 的
data-table/strcmp-chain 可达 handler 链。

legacy 上下文按“是否有 endpoint 映射”判断：

```text
handler                          → 有 endpoint 映射
handler_callee + data-table      → 有 endpoint 映射
handler_callee + strcmp-chain    → 有 endpoint 映射
handler_callee + registration    → 无 endpoint 映射（过滤）
```

这样：

```text
AC15 的 5 个 registration handler_callee 被过滤
TRENDnet 的 data-table/strcmp-chain handler_callee 保留
规则为通用上下文判断，不写固件名
```

该调整后 AC20 回归仍为：

```text
keep 8 / demoted 2 / unresolved 9
truth keep 8/19
```

## 2. AC15 回归（已完成）

```text
keep 34 / truth 32 = 94.1%
truth 召回 32/35 = 91.4%
5 个带标签负样本：0 keep
```

详见 `docs/2026-12-17-full333-ac15.md` 第 6 节。

## 3. AC20 回归（IDA 当前 AC20）

### 输入

```text
truth：bench/entries-ac20-truth19.json（19 个 AC20 CVE 真值函数）
batch：runs/ac20-truth19-batch/batch.json（由 19 条 truth 构造）
```

### 命令

```powershell
python -X utf8 tools\validate_rule_candidates.py `
  --batch runs\ac20-truth19-batch `
  --report runs\ac20-rule-legacy\rule-validation.json `
  --truth bench\entries-ac20-truth19.json
```

### 结果

```text
candidates：19
roles：handler 15 / handler_callee 4
reachable：19
decisions：
  keep：8
  demoted：2
  unresolved：9
```

truth：

```text
keep：8/19 = 42.1%
```

与旧 study 基线对比：

```text
旧 study：keep 7 / review 1 / demoted 2 / unresolved 9 → truth keep 7/19
新 legacy：keep 8 / demoted 2 / unresolved 9 → truth keep 8/19
```

变化：

```text
fromSetWirelessRepeat：旧 study review → 新 legacy keep
其余 11 个 miss 不变
```

结论：

```text
AC20 truth keep：7/19 → 8/19
没有下降；漏报列表没有增加
```

说明：

```text
旧 7/19 是 study_benchmark 的 19 条 truth 运行结果
新 8/19 是 legacy 规则验证器结果
两者在 truth 集上可比；旧 study 还带模型/事实复核层，所以分类不完全相同
```

## 4. D-Link / AC20 补充回归

### 4.0 D-Link DIR-816L 回归（已完成）

IDA 切到 D-Link DIR-816L httpd 后：

```text
batch：runs\dlink-rule-validate\batch-20261217-165050-b97f16
candidates：43
roles：handler 2 / handler_callee 4 / unreachable 37
reachable：6
decisions：review 3 / unresolved 3
```

与 baseline `bench/dlink-rule-validation.json` 对比：

```text
roles / reachable / decisions 完全一致
没有 keep，strict guard 行为不变
```

说明：

```text
D-Link 没有 CVE 真值标签
本次只验证规则线和 legacy 恢复后不回归，不算准确率
```

产物：`bench/dlink-rule-legacy-summary.json`

### 4.0.1 D-Link 与 fwmap 对比

同一 D-Link httpd：

```text
本地规则 legacy：
  candidates 43
  reachable 6（handler 2 / handler_callee 4）
  decisions：review 3 / unresolved 3 / keep 0

fwmap httpd（httpd-focused rootfs view）：
  endpoints 1
  chains 9
  kept chains 1
  kept 函数：FUN_00408e70
  unprotected 1
  耗时 265.2s
```

说明：

```text
1. fwmap 是 endpoint 驱动：httpd 只映射到 1 个 endpoint，链 9 条，kept 1 条
2. 本地规则是危险符号调用者驱动：43 候选里 6 个可达，0 keep
3. fwmap 的 kept 函数 FUN_00408e70 不在本地规则的 6 个可达函数里
4. D-Link 无 CVE 真值标签，无法判断谁准确率更高
```

fwmap 直接对完整 D-Link rootfs triage 时，自动排名选中的是 `bin/wscd`：

```text
full rootfs fwmap：wscd，chains 42，kept 27
```

所以“fwmap 全 rootfs”与“规则线 httpd”不是同一个二进制，不能直接比较。

产物：`bench/dlink-fwmap-compare.json`

## 4.1 AC20 全量候选：默认 cmdi focus 只有 32，改用 general 后 246

第一次用默认参数跑 AC20 collect-only：

```text
未指定 --focus（默认 cmdi）
candidates：32
发现只有 system/popen/doSystemCmd/execve 等命令执行 sink 的调用者
truth 在 batch 中：2/19
```

原因：AC20 truth 大多是**缓冲区溢出**（strcpy/sprintf/sscanf），
默认 `focus=cmdi` 不会收集这些 sink 的调用者。

改用 `--focus general` 重新收集：

```text
agent.py batch AC20 httpd --focus general --collect-only \
  --max-candidates 800 --discovery-tools 260 --total-tools 19460

candidates：246
roles：handler 76 / handler_callee 84 / unreachable 86
reachable：160
```

legacy 验证：

```text
decisions：keep 18 / demoted 7 / filtered 10 / unresolved 125
truth19：keep 8 / unresolved 7 / demoted 1 / not_in_rows 3
truth keep：8/19（42.1%）
truth 覆盖：16/19（3 条仍未进入候选）
带标签负样本：0 keep（1 not_in_rows / 1 unresolved）
```

结论：

```text
1. AC20 之前只发现32个，是 focus=cmdi 导致的，不是固件问题
2. --focus general 后全量候选为 246，truth 覆盖 16/19
3. truth keep 仍为 8/19；剩余 11 个 miss 中：
   7 unresolved、1 demoted、3 not_in_rows
4. 下一步要提高 AC20：减少 unresolved（链/helper/来源）+ 补 3 个未入候选 truth
```

相关产物：

```text
bench/ac20-full-batch-general-summary.json
bench/ac20-full-batch-discovery.json（默认 cmdi 对照）
```

### 4.1.1 AC20 全量 general 的准确率数据

重跑并保存 truth/negatives 汇总：

```text
候选：246
reachable：160
decisions：keep 18 / demoted 7 / filtered 10 / unresolved 125

truth19：
  keep：8
  unresolved：7
  demoted：1
  not_in_rows：3
  coverage：16/19
  recall：8/19 = 42.1%

keep 集合：
  total：18
  truth：8
  非 truth：10
  CVE 标签占比：8/18 = 44.4%（不是严格精确率）

带标签负样本：
  2 个；0 keep（1 not_in_rows / 1 unresolved）
```

非 truth keep 10 个：

```text
form_fast_setting_internet_set
formAddMacfilterRule
formDelMacfilterRule
R7WebsSecurityHandler
formSetQosBand
setDhcpConfig
formSetVirtualSer
fromAdvSetLanip
fromSetIpMacBind
formSetDeviceName
```

其中多个是 AC15 已知 CVE 函数名（R7WebsSecurityHandler、formSetQosBand、
formSetVirtualSer、fromAdvSetLanip、formSetDeviceName）。
如果它们对应 AC20 中的同类真实漏洞，那么把 10 个全部算误报会低估精确率。
所以当前能确定的是：

```text
truth 召回：8/19 = 42.1%
keep 中已知 CVE 比例：8/18 = 44.4%
带标签负样本：0/2 keep
严格精确率：还需要对 10 个非 truth keep 逐条标注
```

产物：`bench/ac20-full-general-accuracy.json`

## 4.2 TRENDnet 回归（已完成）

IDA 切到 TRENDnet TEW-818DRU httpd 后：

```text
batch：runs\trendnet-rule-validate\batch-20261216-195502-8ec093
candidates：181
roles：handler 19 / handler_callee 28 / unreachable 134
reachable：47
decisions：keep 5 / review 5 / demoted 7 / unresolved 30
table_handlers：46
route_strings：84
```

与 baseline `bench/trendnet-rule-validation.json` 对比：

```text
candidates / roles / reachable / decisions 完全一致
keep 5 个函数完全一致：
  sub_3C334  data-table handler_callee
  sub_38A20  strcmp-chain handler_callee
  sub_3B300  data-table handler_callee
  sub_3BFE0  handler
  sub_13FA4  strcmp-chain handler_callee
table_handlers=46、route_strings=84 不变
```

说明：

```text
TRENDnet 的 4 个 handler_callee keep 被 endpoint-mapped 规则完整保留
没有出现旧口径一刀切误伤
legacy 恢复后 TRENDnet 完全无回归
```

产物：`bench/trendnet-rule-legacy-summary.json`

### 4.2.1 TRENDnet CVE 检查

固件：TEW818DRU 1.0.14.6（2018-06-07）。

NVD 关键词 `TEW-818DRU` 共 1 条：

```text
CVE-2025-2958
组件：/usr/sbin/httpd HTTP Request Handler
函数：unknown
类型：denial of service（CWE-404，资源耗尽/拒绝服务）
影响版本：1.0.14.6（与本固件一致）
CVSS：6.5 medium / 7.1 high (v4)
```

结论：

```text
TRENDnet httpd 只有 1 条 CVE，但 NVD 没有点名函数，且类型是 DoS
不是 CMDI/BOF 函数级真值
规则线 keep5 仍无法用公开 CVE 判对错
TRENDnet 仍然是回归/smoke，不是准确率评测
```

产物：`bench/trendnet-cve-httpd-summary.json`

## 5. 产物

```text
bench/ac20-rule-legacy-summary.json
runs/ac20-rule-legacy/rule-validation.json
runs/ac20-truth19-batch/batch.json
test_validate_rule_candidates.py（legacy 上下文/过滤/truth summary）
```

测试：421 条通过。
