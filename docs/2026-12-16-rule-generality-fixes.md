# 规则线通用化修复（2026-12-16）

针对规则线接入 fwmap 通用处理思路后暴露的缺口，做了一轮不针对固件名的通用修复。

## 1. 补全返回目标指针的函数

`statement_taint.TAINT_RETURNERS` 原来只有：

```text
strdup / strndup / strchr / strrchr / strstr / strpbrk / memchr
strtok / strtok_r / basename / dirname
```

新增常见 copy/format API：

```text
strcpy / strncpy / strcat / strncat
sprintf / vsprintf
memcpy / memmove
stpcpy / stpncpy / strlcpy / strlcat
```

这些函数会返回目标/参数指针；若只把它们当 sink，而单调用赋值又把污点清掉，
会出现：

```c
p = strcpy(buf, tainted);
system(p);          // 以前可能漏掉
```

现在 `p` 保留污点。

注意：`snprintf/vsnprintf` 返回长度而不是目标指针，所以没有加入。

测试：

```text
test_copy_return_value_keeps_taint
```

## 2. validator 识别泛化

`_is_validator` / `_guard_validator` 原来只检查 `sub_`/`FUN_` 命名的 helper，
并要求至少两个内容检查和 0/1 返回。现在：

```text
不再限制函数名：check_xss / validate_input 等命名也会尝试识别
返回布尔字面量接受：0/1/false/true
一个内容检查 + 布尔返回也可以识别
仍然只把命中链交 review，不 demote
```

这些 helper 的共同特征：

```text
参数中包含污点变量
函数体内对参数做字符/模式检查（strchr/strstr/...）
用注入相关字面量比较
返回布尔值
```

仍然保守：

```text
识别到过滤器 → review（validated-by-<函数>）
不是 keep，也不是安全/demoted
```

测试：

```text
test_guard_content_filter_marks_chain_for_review（已有）
test_named_single_check_validator_is_detected（新增 check_xss + true/false + 单检查）
```

限制：

```text
循环式/白名单/自定义比较的过滤器仍可能识别不到
函数体过大（>8000 字符或 >160 行）不分析
返回非布尔字面量（如 -1/0）不识别
```

这些情况下可能留在 keep，需要后续扩展，但不会因此把已识别过滤器误降级。

## 3. 裸路由：尝试后回退

`entry_chain._route_like` 之前只接受：

```text
/ 开头
带扩展名
goform/ cgi-bin/ boafrm/ 前缀
* 结尾
```

本轮曾尝试接受保守裸标识符（`telnet` / `backdoor` / `upgrade`），
但在 TRENDnet 验证时出现了严重过映射：

```text
table_handlers：46 → 230
reachable：47 → 166
大量 wps_display / wps_reg 等普通回调名被当成路由
```

原因是镜像数据表扫描会看到大量普通字符串/回调名，裸标识符无法与
真实裸路由区分。因此已回退：

```text
不再接受裸标识符
保留 / 开头、扩展名、goform//cgi-bin//boafrm/ 前缀、* 结尾
继续排除 MIME
```

回退后 TRENDnet：

```text
table_handlers = 46
reachable = 47
与修复前一致
```

代价：

```text
真正的裸路由（无前缀/无扩展名/无 *）仍识别不到；
后续如果要支持，需要一个不会把普通回调名当路由的上下文信号，
不能简单接受所有裸标识符。
```

测试：

```text
test_route_shape_rejects_mime_types
  telnet / backdoor / wps_display 反向
  image / not a route 反向
  带模式的路由保持正向
```

## 4. 验证

```text
全量测试：415 条通过
```

### AC15 定向规则回归（IDA 当前为 AC15）

用 `agent.py study` 对 3 个 AC15 真值函数做了无模型定向回归：

```text
formSetIptv 0xb04d4：
  completed，decision=keep，chain 2/keep 2/review 0/demoted 0

formSetFirewallCfg 0xac678：
  completed，decision=keep，chain 4/keep 1/review 0/demoted 3

fromAdvSetLanip 0x5317c：
  completed，decision=keep，chain 20/keep 1/review 0/demoted 19
```

3 个函数仍保留可 keep 的链，规则线可正常运行。
这不是 35 CVE 全量回归，只是定向检查。

本次没有新增固件特判名；逻辑均为通用规则。

## 5. 仍需回归

原文档引用的是旧 `mango-agent` 路径，当前仓库原本没有 benchmark；
本轮先跑了全量单元测试，随后把 benchmark 移植到本仓库并补跑了 AC15 5 入口 smoke。
TRENDnet 和 AC15 35 CVE 全量尚未复跑。

### benchmark 来源与移植

原 benchmark 文件只在 `D:\chatgpt\fusion-agent\bench\` 找到：

```text
study_benchmark.py
entries-ac15-full.json（333 个入口）
```

它是 fusion-agent 的项目文件，配置指向旧的 `mango-agent`，和当前
`mango-sync` 无关；没有修改 fusion-agent。

为了测当前代码，把 benchmark 移植到了当前仓库：

```text
bench/study_benchmark.py
bench/entries-ac15-full.json
bench/entries-ac15-smoke.json（5 个 AC15 真值入口）
```

移植版直接通过子进程调用当前仓库的：

```text
agent.py study <binary> --address ... --run-dir ...
```

不依赖 fusion 配置。

### AC15 5 入口 smoke 结果

```text
python bench/study_benchmark.py `
  --binary D:\chatgpt\ac15-reference\squashfs-root\bin\httpd `
  --entries bench\entries-ac15-smoke.json `
  --max-tools 24 --max-questions 8 --depth 2 `
  --out runs\study-bench\ac15-smoke-regression
```

全部 5 个入口 completed，upper_bound：

```text
formSetIptv             supported=2
formSetFirewallCfg      supported=2, insufficient=2
fromAdvSetLanip         supported=2, insufficient=18
formSetDeviceName       supported=1, insufficient=3
R7WebsSecurityHandler   supported=2
```

注意：

```text
upper_bound 不是 35 CVE 真值召回，只是规则结构是否仍有 supported 上界；
这次也没有复跑 TRENDnet；
5 个入口耗时约 20 分钟，333 全量需要分批。
```

### AC15 35 CVE 真值回归结果

```text
35 entries completed
keep 32 / demoted 2 / unresolved 1 / review 0
修复前基线：keep 32 / demoted 2 / unresolved 1
```

非 keep：

```text
formQuickIndex         unresolved（0 链）
formSetSafeWanWebMan   demoted（1 链）
fromWizardHandle       demoted（36 链）
```

结论：本轮通用化修复没有改变 AC15 35 CVE 真值的 keep 覆盖。
完整静态收尾（含 Agent 对比、D-Link 跨厂商）见
[static-closure.md](2026-12-16-static-closure.md)。

建议用你现有的外部 benchmark 复跑：

```text
AC15：
  keep / review / demoted / unresolved 计数
  35 CVE 真值覆盖

TRENDnet：
  NTP 过滤链是否 review
  data-table 裸路由 handler 是否增加
```

需要重点观察：

```text
1. TAINT_RETURNERS 扩大会不会增加 keep/review 链（尤其 copy 返回值）
2. validator 泛化会不会让 review 明显增加
3. 裸路由会不会引入新的 data-table handler 误映射
```
