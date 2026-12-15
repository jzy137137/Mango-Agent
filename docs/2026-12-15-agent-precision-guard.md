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

用 strict guard 和更新后的 prompt 重跑了 60 个候选（6 workers，balanced + escalation）：

```text
35 CVE 真值：
  supported 29/35（82.9%）
  cmdi 4/4
  overflow 25/31
  漏报：
    formQuickIndex（无链）
    formSetQosBand（budget_exhausted）
    formSetSafeWanWebMan
    fromAdvSetLanip
    fromWizardHandle
    R7WebsSecurityHandler

25 个负样本：
  原有 5 个 negative：0/5 supported
  扩展 20 个 non_truth：1/20 supported
    唯一 supported 是 sub_B02E8，finding 归因到 handler formSetIptv
    属于同一真值路径，不是独立误报
```

汇总：

```text
agent 真值召回：29/35（82.9%）
agent 独立误报：0
agent 额外 supported：1 个 helper 归因（sub_B02E8 → formSetIptv）
```

结果文件：

```text
runs/agent-strict-validation-60.json
```

## 与规则的对比状态

当前仓库里可用的规则基线仍是 4 个 cmdi 的 4/4，没有同口径的 35 CVE + 25 负样本批量结果。
因此：

```text
Agent：29/35 真值，cmdi 4/4，独立误报 0
规则：只有 4 cmdi 4/4 基线，无法做完整同口径 precision 对比
```

要做严格规则对比，需要规则侧也跑同一份 35 + 25 集合；本次未执行。
## 当前状态

```text
分支：agent/online-deepseek
测试：299 条通过
未重跑全量 35/333（节省 API）
```

## 说明

- strict guard 只对带 objective / stability_guard 的 autonomous 运行生效；不改变规则 keep。
- 离线回放是“用新 guard 过滤已有证据”的估计；模型在新 prompt 下的完整召回仍需小样本或后续验证。
- 独立 supported 从 31 降到 2，仍需人工确认这 2 个是否有真实价值。
