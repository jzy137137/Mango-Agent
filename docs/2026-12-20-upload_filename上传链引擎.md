# 补上 multipart filename → 命令执行链的静态引擎（`upload_filename`）

日期：2026-12-20。起因是 D-Link M32 1.11B02 `sub_419930` 的自动 Study
返回 `unresolved / chain_count=0`，而人工读伪代码确认它会把 multipart 的
`filename` 带进 `_exec_cmd("chmod 666 \"%s\"", s)` / `tar ... %s` 的 shell 文本。
这是自动静态链的明确假阴性；本次补的是一个专门的 fallback 引擎。

## 改了什么

- 新增 `mango/analysis/upload_flow.py`。
- `mango/tools/study_pipeline.py`：
  - `select_auto_chains` 增加第三顺位 `upload_filename` 回退
    （statement → hybrid → upload_filename）。
  - 新增 `Pipeline.upload_filename_chains()`。
  - `--chain-engine upload_filename` 可单独指定。
  - `handler_only` 的保底判断不误伤专门的 upload 引擎。
- `agent.py`：`study --chain-engine` 的 choices 增加 `upload_filename`。
- 新增 `tests/test_upload_flow.py` 4 项测试。

## 引擎如何恢复证据

`upload_flow.analyze(ida, address)` 只从 IDA `decompiler_info` 的
`lines` 取证据，不调用模型：

1. 找到 `Content-Disposition` 解析中把某个缓冲区与 `"filename"` 比较的
   statement（本函数是 line 260 的 `strncmp(v21, "filename", 8) `），
   作为 source：`multipart_filename`、`source_param="filename"`。
2. 沿后续赋值/字符串构造调用做保守的局部别名闭包
   （`v21 → v22/v25 → ptr → v164 → s`），同时保留写缓冲区相关的
   偏移（本函数是 `0x5D9`，对应 `a1 + 0x5D9` 的路径缓冲区别名）。
3. 采集 `strpbrk(str, mask)`、`strstr(str, "../")` 等 guard。
   记录 `guard_filter` 和 `guard_bypass.missing_chars`。
   - 若黑名单少了反引号或 `$`：`validated=None`，这是静态可尝试的链；
   - 若掩码同时包含反引号和 `$`：`validated="strpbrk"`，按现有规则交给
     人工 review，不直接 keep。
4. 找 `_exec_cmd(fd, file, func, line, fmt, ...)`（`fmt` 是第 5 个参数）
   或直接 `system/popen/exec*`，确认 fmt/参数收到 filename 派生值或
   同一路径缓冲区偏移，生成标准 Study chain：
   - `source.kind=external_input_candidate`, `source.source_param=filename`
   - `sink.api=system`（实际 wrapper：`_exec_cmd`，`wrapper` 字段保留）
   - `sink.sink_category=ci`、`via` 为实际带出值的表达式
   - `chain_engine="upload_filename"`、有效 `evidence_id` 与 statement index
5. 这条 `system` 命令 sink 走既有的 `keep_rules`/`function_keep`；因此
   chain 会进入既有 report、triage、dynamic_queue 数据结构，不另建旁路文件。

这是**基于伪代码模式的特化恢复**，不是通用 taint 的证明；它要求
filename 比较、字符串构造/别名和 shell wrapper 同时出现，属于保守的
候选生成，最终是否可利用仍以人工/动态验证为准。

## D-Link M32 1.11B02 实测（同一个 IDA 会话）

同一命令：

```bash
python -X utf8 agent.py --config runs/dlink-m32-20261220/config.local.json \
  study D:\chatgpt\cross-fw\dlink-m32\httpd --address 0x419930 \
  --depth 2 --max-tools 24 --max-questions 8 --chain-engine auto \
  --run-dir runs/dlink-m32-20261220/study-419930-upload2
```

结果对比：

| | 补引擎前 `study-419930` | 补引擎后 `study-419930-upload` |
|---|---|---|
| used engine | `statement` | `upload_filename` |
| analysis_status | `no_chain_extracted` | `chains_extracted` |
| chains | 0 | **10** |
| keep | `unresolved` | **`keep`（10/10）** |
| triage | D:1 | **A:10** |
| dynamic_queue | [] | **1 条**（filename → system，priority 6） |

`keep.judge.score=11`，reasons：command-sink、external-wrapper-source、
candidate-bonus、multiple-kept-chains、induced-sink。报告的 10 条链涵盖
`chmod 666 "%s"` 与 `tar -zxvf %s ... && rm -rf %s &` 等 `_exec_cmd` 调用；
此前人工 trace 已经确认 `sub_419930` 的 `_exec_cmd` 会实际 execve
`/bin/sh -c`（见前一份 D-Link 报告）。

证据：
`docs/evidence/2026-12-20-dlink-m32-111b02-flupl/mango_study_after_summary.json`、
`mango_study_after_keep.json`、`mango_study_after_dynamic_queue.json`、
`mango_study_after_report.md`、`mango_study_after_triage.csv`。

## 第二个真实函数（泛化后）

为了不只用原函数自证，又把 filename 匹配从精确 `"filename"` 扩到包含
`filename` 的字面量（例如 `strstr(haystack, "; filename=\"")`），并保留
`strncpy((char *)(a1 + 0x3F1), ...)` 这种结构体字段偏移，然后用同一
`--chain-engine auto` 跑了另一个真实上传 handler `sub_417280`（cfgsave）：

- `used=upload_filename`，**1 条链**：`strstr(..., "; filename=\"")`
  → `strncpy(a1+0x3F1)` → `snprintf(v41, "/tmp/%s", a1+0x3F1)`
  → `_exec_cmd("txtConfig commit %s", v41)`
- `decision=keep`、`keep_count=1`、triage A:1、`dynamic_queue=1`、judge score=10
- 证据：`docs/evidence/2026-12-20-dlink-m32-111b02-flupl/mango_study_417280_summary.json`
  等。补动态 multipart 载荷后，`/cfgsave/upload` 自动得到 `dynamic_confirmed`。

这证明引擎不是写死 `0x419930` 或某一串字面量；但仍只在同一个 D-Link 二进制
的两个上传 handler 上实测。

## 补引擎后对 D-Link M32 1.11B02 的全量复跑

用和 Edimax 全量相同的口径，对这个 `httpd` 重新收集两类候选：

- overflow：191 个
- cmdi：11 个
- 按地址去重后：**196 个候选**（不是整个二进制所有函数）

命令模式：`agent.py study --depth 2 --max-tools 24 --max-questions 8
--chain-engine auto`，无 `--model`，每个候选独立目录；全部 **196/196 完成，
0 失败**。

| 结果 | 数量 |
|---|---:|
| keep | **7 个函数** |
| review | 23 |
| unresolved | 166 |
| demoted | 0 |
| 提取链总数 | 157 |
| keep 链数 | **40** |
| dynamic_queue | **11**（7 个 keep 函数都有队列） |

| 引擎 | 函数数 |
|---|---:|
| statement | 190 |
| hybrid | 4 |
| upload_filename | **2** |

两个 `upload_filename` keep 就是此前单函数验证的：

- `sub_419930`：10 链，1 条 queue
- `sub_417280`：1 链，1 条 queue

其余 5 个由 statement 原引擎 keep：`sub_42FF90`、`sub_454F30`、`sub_456660`、
`sub_469FA0`、`sub_479C80`。

**CVE 名称核对**：这台 `httpd` 是 stripped，196 个候选函数名全部是 `sub_*`，
也没有提取到端点字符串，离线 NVD 名称核对全部是 `no_searchable_name`
（191+11 个原池候选；union 196 个同样没有可搜索名称）。因此这次无法用
“keep∩CVE 名称重合率”做判断；不能把 0 当作没有漏洞。

**补动态后的自动验证**：

- `mango/dynamic/poc_build.py` 增加 `multipart_filename` 通道：
  `channel_of()` 识别该 source，`filename_payloads()` 用反引号/`$()` +
  `${IFS}` 生成 filename，`build_requests()` 构造
  `multipart/form-data` body（字段名 `module`）。
- 为两个 upload handler 补了端点映射：
  `sub_419930 → /flupl/nodered`（选 chain_index 4，line 633 的
  `chmod 666 "%s"` sink），`sub_417280 → /cfgsave/upload`（chain_index 0）。
  端点来自此前的本地探测，不是自动静态推导。
- 用 `agent.py dyn` 自动跑全量 11 条队列（每条 `cmd=touch dlink_dyn_proof`，
  `check=/dlink_dyn_proof`，`--no-retry`，timeout 4s）：
  - **`sub_419930` → `dynamic_confirmed`**（1 请求 exec-confirmed；此前手工 trace 同）
  - **`sub_417280` → `dynamic_confirmed`**（1 请求 exec-confirmed）
  - 其余 5 个函数的 9 条链：`dynamic_no_crash`，但原因要看清——
    它们 `endpoints=[]`，runner 只能猜 `POST /goform/sub_<address>`，
    **不是命中真实 handler 的阴性结果**
  - 7 次运行的 control 全部 no-crash，`env_broken=false`
  - 合计 verdict：**dynamic_confirmed 2 条链 / 2 个函数**，
    dynamic_no_crash 9 条链（其中9条端点未映射）

自动动态汇总：`runs/dlink-m32-20261220/full-dynamic-summary.json`；
证据：`docs/evidence/.../dlink_full_dynamic_summary.json`、
`dlink_dyn_419930.json/md`、`dlink_dyn_417280.json/md`。

汇总：`runs/dlink-m32-20261220/full-static/full_summary.json`
（另见 `docs/evidence/.../dlink_full_static_summary.json`）。

## 测试

- `tests/test_upload_flow.py`：上传文件名→`_exec_cmd` 恢复、完整 mask 走
  review、不含 filename 的函数不产链、`select_auto_chains` 第三顺位。
- 泛化后新增 1 项 (`strstr` 字段偏移) 测试：共 5 项 upload-flow 测试。
- 动态 builder 新增 3 项 multipart 测试：`tests/test_dynamic_upload.py`。
- 全量：**335 tests OK（skipped 2）**。

## 还没补的部分

- 两个上传 handler 的端点映射是本轮手工确认后补入 report 副本的，尚未在
  Study/endpoint-discovery 里自动推导；其余 5 个 keep 函数仍无 endpoint。
- `channel_of`/`build_requests` 的 multipart 分支当前字段名固定为 `module`、
  payload 里避免 `/`/`\`；这是 D-Link flupl 的已验证形状，换其他固件需要适配。
- 该引擎目前只做本函数内的局部别名，未做跨函数/回调表全符号传播；
  遇到其他 handler 模式时可能需补规则。
- 10 条链是候选集合，其中不同 action/分支的可用性由动态或人工确认。
