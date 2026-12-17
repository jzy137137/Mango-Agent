# 外部工具接入简化：三步接入（2026-12-17）

## 1. 目标

不改变既有证据逻辑，只减少人的操作：

```text
原来：
  安装环境 → 手动跑命令 → 写 manifest → 写 adapter → 手动对比 → 记各种 Agent 参数

现在：
  准备工具 → 填配置卡 → 跑一条验证命令 → Agent 直接使用
```

## 2. 三步接入

### 第 1 步：准备工具

把工具放到本机，装好依赖。

fwmap 当前已经具备：

```text
D:\chatgpt\fwmap\fwmap-upstream
Ghidra
JDK
```

插件会自动查找源码、Ghidra、JDK，一般不需要手写路径。

### 第 2 步：填配置卡

文件：

```text
tools/tool_configs/fwmap.json
```

内容：

```json
{
  "name": "fwmap",
  "complete_tool": "plugin.fwmap.triage",
  "evidence_class": "external_report",
  "timeout_seconds": 3300,
  "output": "report.json",
  "direct_args": [
    "triage", "{rootfs}", "-o", "{outdir}", "--no-llm", "--no-verify"
  ],
  "small_tools": [
    "plugin.fwmap.scan", "plugin.fwmap.routes",
    "plugin.fwmap.m2", "plugin.fwmap.m3", "plugin.fwmap.auth"
  ]
}
```

人只需要写清楚：

```text
完整工具叫什么
直接运行的命令是什么
输入/输出是什么
小工具有哪些
证据等级是什么
超时多少
```

对于输出结构标准的工具，后续可以复用通用 adapter；fwmap 已有专用 adapter。

### 第 3 步：跑一条验证命令

```powershell
python tools\verify_tool.py fwmap --rootfs D:\chatgpt\ac15-reference\squashfs-root
```

它会：

```text
1. 用同一套参数直接运行 fwmap
2. 再通过 plugin.fwmap.triage 运行
3. 归一化后比较 stats/findings/conclusions/binaries
4. 一致才写 verified marker
```

也可以复用已有结果，避免重复跑 10 分钟：

```powershell
python tools\verify_tool.py fwmap `
  --direct-report runs\fwmap-triage-ac15-ref3\report.json `
  --plugin-result bench\fwmap-triage-ac15-plugin.json
```

AC15 已验证结果：

```text
direct: findings=52 conclusions={kept:52, confirmed:0, chains:114, demoted:62}
plugin: findings=52 conclusions={kept:52, confirmed:0, chains:114, demoted:62}
match=True diffs=0
VERIFIED=true
```

marker：

```text
bench/fwmap-tool-verification.json
```

## 3. Agent 简化入口

原来需要手动组合：

```text
--tools plugin.fwmap.triage
--prelude-tool plugin.fwmap.triage
--prelude-args {...}
--accept-external-report
```

现在只需要：

```powershell
python -X utf8 agent.py auto "分析 AC15 固件，报告 formSetIptv 是否存在命令注入候选" `
  --binary D:\chatgpt\ac15-reference\squashfs-root\bin\httpd `
  --focus cmdi `
  --complete-tool plugin.fwmap.triage `
  --rootfs D:\chatgpt\ac15-reference\squashfs-root
```

`--complete-tool` 自动完成：

```text
1. 根据插件 schema 构造 prelude 参数：
   plugin.fwmap.triage 只声明 rootfs → 只传 rootfs，不再错误地传 binary
2. allowlist = complete tool + 本地工具集（本地工具可选）
3. 自动打开 external_report 接受模式
4. 自动在模型前运行一次完整工具
5. task 自动追加“直接采用完整结果 findings，本地小工具可选”
```

人不再需要记住 allowlist / accept-external-report / prelude 参数。

## 4. 逻辑不变

### 4.1 证据分级不变

```text
external_report：
  fwmap triage 完整结论
  --complete-tool / --accept-external-report 时可直接 supported

tool_reported：
  m2/m3/auth/scan 等小工具
  仍然只是线索

local_evidence：
  IDA 小工具
  strict guard 仍然生效
```

### 4.2 strict guard 不变

```text
不打开 external_report 接受模式：
  外部结果仍是 hint
  supported 必须本地 handler + extract_chains + request 来源证据
```

### 4.3 一致性验证仍是门槛

```text
verify_tool.py：direct vs plugin 对比
match=false 时 VERIFIED=false，退出码非 0
只有 match=true 才写 verified marker
```

### 4.4 其他边界不变

```text
不写固件特判
不自动安装工具
不自动动态验证
LLM 复核/NVD 校验默认关闭，需要显式开启
```

## 5. 改动的文件

```text
tools/tool_configs/fwmap.json
tools/verify_tool.py
tools/run_agent_eval.py（complete arm 已存在）
agent.py：
  prelude_request_for()
  complete_tool_allowlist()
  auto --complete-tool / --rootfs
  task 自动提示、external_report 自动接受
bench/fwmap-tool-verification.json
test_verify_tool.py
test_agent.py（新增 prelude/allowlist 测试）
```

## 6. 验证结果

### verify_tool

```text
verify fwmap
direct: findings=52 ...
plugin: findings=52 ...
match=True diffs=0
VERIFIED=true
```

### complete-first CLI

AC15 运行（`runs/explore-20261217-203558-b0f0bb`）：

```text
prelude：plugin.fwmap.triage，args 只有 {'rootfs': ...}（没有误传 binary）
complete_first=true
accept_external_report=true
status=completed
review=supported
findings：0xb04d4 supported
elapsed_seconds=590.28
rounds=2；tool_calls=6
```

证据：

```text
E0001 functions          local_evidence
E0002 string_page        local_evidence
E0003 plugin.fwmap.triage external_report
E0004 decompile          local_evidence（可选复核）
E0005 extract_chains     local_evidence（可选复核）
E0006 entry_role         local_evidence（可选复核）
```

说明：

```text
完整工具由 prelude 自动执行并给出 external_report
Agent 之后又自动选择本地 decompile/extract_chains/entry_role 作为可选复核
这是允许的：本地小工具可选，不是强制
如果只想 pure complete-only，可加 --tools plugin.fwmap.triage
```

## 7. 测试

```text
test_verify_tool.py：配置卡/参数构造/复用结果对比
test_agent.py：prelude 参数按 schema 构造、complete allowlist complete-first
test_agent_eval_runner.py / test_plugin_system.py 保持不变
```

全量测试待补。
全量：414 条通过。
