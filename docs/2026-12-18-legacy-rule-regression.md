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

## 4. 仍未验证

### 4.1 AC20 不是全量：全量候选采集只发现 32 个

为了确认 AC20 的 8/19 是否全量，补跑了 `agent.py batch --collect-only`：

```text
AC20 httpd batch collect-only：
  candidates：32
  roles：handler 12 / handler_callee 5 / unreachable 15
  reachable：17
```

用 legacy validator 验证这 32 个候选：

```text
decisions：keep 4 / filtered 1 / unresolved 12
```

与 19 条 truth 的交集：

```text
truth 在 batch 中：2/19
  1 个 keep（TendaTelnet）
  1 个 unresolved
其余 17 个 truth 根本不在 batch 中
```

结论：

```text
AC20 的 8/19 只是 19 条 truth 样本上的规则回归
不是 AC20 全量候选
当前 AC20 全量候选采集只发现 32 个，覆盖不到 17/19 真值
```

下一步需要改的是 **AC20 候选发现**（路由/数据表/handler 入口），
而不是只调 keep 规则；在候选集补全之前，AC20 不能叫全量验证。

相关产物：`bench/ac20-full-batch-discovery.json`

## 4.2 仍未验证

```text
TRENDnet 规则回归（需要 IDA 加载 TEW818DRU httpd）
D-Link 规则 smoke（需要 IDA 加载 DIR-816L httpd）
```

当前 IDA 是 AC20，无法同时验证其他厂商。切换后按同样命令补跑：

```powershell
# TRENDnet
python -X utf8 tools\validate_rule_candidates.py `
  --batch runs\trendnet-rule-validate\batch-20261216-195502-8ec093 `
  --report runs\trendnet-rule-legacy\rule-validation.json

# D-Link
python -X utf8 tools\validate_rule_candidates.py `
  --batch runs\dlink-rule-validate\batch-20261217-165050-b97f16 `
  --report runs\dlink-rule-legacy\rule-validation.json
```

预期（endpoint-mapped handler_callee 规则已保留 TRENDnet 数据表/strcmp 链）：

```text
TRENDnet：reachable 47、table_handlers=46 不回归
D-Link：规则可运行、strict guard 不变
```

## 5. 产物

```text
bench/ac20-rule-legacy-summary.json
runs/ac20-rule-legacy/rule-validation.json
runs/ac20-truth19-batch/batch.json
test_validate_rule_candidates.py（legacy 上下文/过滤/truth summary）
```

测试：421 条通过。
