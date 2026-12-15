# Agent supported 精确率修复（2026-12-15）

## 问题

全量 333 个候选复核后，Agent 给出了 62 个 supported：

```text
35 CVE 真值：30 supported
5 原有负样本：0 supported
20 扩展 non_truth：1 supported（helper）
273 剩余候选：31 supported
```

31 个剩余 supported 与 CVE 32 核对：

```text
地址匹配 CVE 真值：0/31（remaining 已排除真值）
CVE 路径 helper：9/31
独立于 CVE 的 supported：22/31
```

抽查发现：

```text
sub_65584：摘要自己说未证实，却给了 supported
cmpPolicyFile：entry_role = unreachable
sub_831B8：entry_role = unreachable
sub_C24C0：unreachable / handler_callee 不一致
```

## 修复：strict supported guard

对 objective 运行（stability_guard=True、非 batch）的 autonomous supported finding 增加校验：

```text
1. 地址必须解析到函数名
2. entry_role(name) 必须是 handler
   - handler_callee helper 不允许作为独立 supported
   - unreachable 不允许
3. 该地址的 extract_chains 必须返回至少一条链
4. 必须有请求源证据：
   - classify_source request_getter / request_api
   - 或 chain source kind = external_input_candidate
   - 纯 config / unknown 不接受
5. finding 标题/摘要不能自相矛盾（未证实/证据不足/insufficient 等）
```

不满足的 finish 会被拒绝，并反馈给模型：

```text
Strict supported guard: <reason>
```

同时更新 prompt，提示模型在 finish 前满足上述条件；helper 必须归因到 handler 或直接 insufficient。

## 离线回放（不调用 API）

用新 guard 回放已有运行证据：

```text
truth 30 个 supported：
  pass 29 / fail 1（formQuickIndex：extract_chains 空链）
  → truth 保守召回 29/35（82.9%），cmdi 4/4

remaining 31 个 supported：
  pass 2 / fail 29
  pass：formSetParentControlEnable、formDLNAserver
  fail 原因：
    handler_callee helper
    unreachable
    extract_chains 无链
    config-only / 无请求源
    finding 自己说未证实

negative 1 个 helper supported：
  fail 1（sub_B02E8 是 handler_callee helper）
```

预期全量：

```text
supported：31（29 CVE truth + 2 独立）
CVE 召回：29/35（82.9%），cmdi 4/4
之前 31 个 remaining supported 中的 29 个噪声被过滤
```

## 少量 API 抽检

只跑了 3 个候选，未重跑全量：

```text
formSetIptv（真值 handler）
  → supported，strict guard 通过

sub_B00FC（formSetIptv helper）
  → 模型把 finding 归因到 handler formSetIptv，supported
  → helper 不再作为独立 supported

sub_65584（之前 noisy supported）
  → insufficient_evidence
```

## 12 例部分端到端验证

在不重跑全量的情况下，用 4 workers 跑了 12 个候选（balanced + escalation）：

```text
truth_panel（6）：
  supported 5/6
  formQuickIndex → insufficient_evidence（无链，按严格 guard 拒绝）

noise_panel（6）：
  sub_B00FC → supported，finding 归因到 handler formSetIptv（不是独立 helper）
  formDLNAserver → supported（离线 strict 复盘中通过的独立候选）
  sub_83FB4 → insufficient_evidence（handler_callee helper）
  cmpPolicyFile → insufficient_evidence（unreachable）
  sub_831B8 → insufficient_evidence（unreachable）
  sub_65584 → insufficient_evidence（未证实）
```

约用 12 个候选的 API 调用，没有跑 333 个。

它能验证：

```text
strict guard 在真实模型输出上生效
helper / unreachable / 未证实不再 supported
truth handler 仍可 supported
formQuickIndex 的无链真值被拒绝
```

它不能替代：

```text
完整的 35 CVE recall 统计
完整的 precision / 全局误报率
```

结果文件：

```text
runs/agent-partial-validation.json
```

## 35 + 25 正式验证（strict guard）

第一轮 strict 结果：

```text
35 CVE 真值：29/35（82.9%），cmdi 4/4，overflow 25/31
25 负样本：0 个独立误报；1 个 helper 归因（sub_B02E8 → formSetIptv）
```

漏报 6 个真值：

```text
formQuickIndex
formSetQosBand（budget_exhausted）
formSetSafeWanWebMan
fromAdvSetLanip
fromWizardHandle
R7WebsSecurityHandler
```

进一步检查发现 `formSetQosBand` / `formSetSafeWanWebMan` / `R7WebsSecurityHandler` 的证据本身已满足 strict guard，只是模型因为
“没有 callers / 认证约束 / 运行期边界未证明”而退成 insufficient。

据此只调整 prompt：

```text
strict 证据已满足时，应给 supported；
auth bypass、exploitability、runtime reachability 放入 missing_evidence；
callers 缺失本身不等于反证。
```

复验 35 个 CVE 真值（6 workers，balanced + escalation）：

```text
supported 33/35（94.3%）
cmdi 4/4
overflow 29/31
漏报：
  formQuickIndex（无链）
  fromAdvSetLanip（无请求派生写 sink）
```

复验 25 个负样本：

```text
原有 5 个 negative：0/5 supported
扩展 20 个 non_truth：1/20 supported
  唯一 supported 是 sub_B02E8，归因到 handler formSetIptv
独立误报：0
```

结果文件：

```text
runs/agent-strict-validation-35-r2.json
runs/agent-strict-validation-neg-r2.json
runs/agent-strict-validation-60.json
```

## 与规则的对比状态

当前仓库里可用的规则基线只有 4 个 cmdi 的 4/4。

尝试用规则侧同口径跑候选：

```text
python agent.py batch <httpd> --focus general --method study --max-candidates 2 --run-dir runs/rule-smoke
```

2 个候选耗时 388.6 秒；按此速度 333 个候选约 18 小时，不适合当前环境。

因此当前只能记录：

```text
Agent：33/35 真值，cmdi 4/4，独立误报 0
规则：只有 4 cmdi 4/4 基线
同口径 35+25 规则结果：未取得（规则 study 2 个候选 388.6 秒）
```

## 2 个独立 supported 的静态复核

```text
formDLNAserver @ 0xb2184
  request_getter sub_2BA8C → scanList → sprintf 累积写 4096 字节栈缓冲
  未见长度/容量检查，证据较强

formSetParentControlEnable @ 0x8770c
  handler + sscanf 无宽度限制写栈缓冲；
  chain source 标为 external_input_candidate，
  但摘要也提到 config_api，可控性仍需动态/人工确认
```

两者都通过 strict guard；结论是静态假设成立，不等于动态确认。

## callsite 地址标注

`validate_finish` 现在会在 strict 通过后解析 finding 地址所属函数：

```text
若 finding 地址是 callsite，则附加：
  resolved_function
  canonical_address
```

报告渲染会增加：

```text
所属函数：<name> @ <start>（原位置为 callsite）
```

离线验证：`sub_B00FC` 的 `0xb0860` 解析为 `formSetIptv @ 0xb04d4`。

## 当前状态

```text
分支：agent/online-deepseek
测试：300 条通过
远端：待本轮提交后推送
```

## 说明

- strict guard 只对带 objective / stability_guard 的 autonomous 运行生效；不改变规则 keep。
- 35+25 最新复验是 33/35 和 0 独立误报；全量 333 没有重跑。
- 规则同口径结果仍缺；当前不能严谨地说 Agent 已追平/超过规则。
