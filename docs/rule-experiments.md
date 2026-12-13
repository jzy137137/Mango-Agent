# 规则实验分支：`rules/experiments-20261213`

这个分支是 `D:\chatgpt\mango-agent` 工作区里那批**未提交的规则实验**的版本化快照。
它们不属于 `main` 的稳定规则流程；`main` 仍然保持原有的规则行为。

## 来源

- 来源目录：`D:\chatgpt\mango-agent`（本地副本，几乎整个项目都是 untracked）；
- 快照时间：2026-12-13；
- 本分支基线：`main` 的 `445ec35`（agent 层已收进 `agent_layer/`）；
- 复制方式：只复制规则相关文件，不做整目录覆盖。

## 包含什么

| 文件 | 作用 |
|---|---|
| `candidate_scope.py` | 从端点/handler 证据生成**建议性**候选范围；范围外只影响评分，不删除候选 |
| `function_judge.py` | 函数级评分：命令 sink、source 溯源、guard、容量、端点映射等；可把 keep 降级 |
| `entry_chain.py` | 从二进制自身推导已注册 handler，再判断 helper 是否可从入口到达；默认过滤不可达 keep |
| `rule_gate.py` | 新增 induced wrapper sink 参数位置处理、`numeric_narrowed` 降级、C 整数后缀常量识别等 |
| `study_pipeline.py` | 把 `candidate_scope` / `function_judge` / `entry_chain` 接入 keep 阶段 |
| `ctree_taint.py` | 更新的 ctree def-use / induced sink 逻辑 |
| `flow_analysis.py` | 更新的伪代码链提取与字段 |
| `test_entry_chain.py` | entry-chain 过滤测试 |
| `test_rule_gate.py` / `test_ctree_taint.py` | 对应规则测试更新 |

## 行为变化

相对 `main`，这个分支在默认配置下会：

1. 运行 `function_judge.evaluate()`，keep 可能被降级为 `function-judge`；
2. 默认启用 `entry_chain_filter`，没有注册 handler 可达路径的 keep 会被设为 `filtered`；
3. 如果配置了 `candidate_scope_path`，范围外候选会在评分中失去加分，但不会被删除；
4. `rule_gate` 对 wrapper 诱导 sink、数值收窄和带后缀常量的判定更细。

因此**同一目标在 main 和本分支上跑出的 keep 可能不同**。这是实验分支，不是已确认的规则修正。

## 验证状态

```powershell
python -m unittest discover -p "test_*.py"
```

当前结果：**185 条通过**（包含 agent 层、规则实验和 entry-chain 测试，全部为合成数据，
不连接真实 IDA/模型）。这只能说明本地逻辑自洽，不代表真实固件回归已完成。

## 合并建议

- 先在真实样例上对比 main 与本分支的 keep 差异，确认 `function_judge` / `entry_chain` 的默认行为符合预期；
- 再决定是否把 `entry_chain_filter` 默认值、`candidate_scope` 配置项写进 `config.example.json`；
- 合并时优先按文件 review，不建议整目录覆盖；
- 合并前确认 `D:\chatgpt\mango-agent` 里没有本分支未包含的更新。
