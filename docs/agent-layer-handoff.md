# Agent 层交接与合并清单

状态时间：2026-12-13。实现已完成，`main` 尚未合并。

## 分支

```text
main                     dbca4b0
feature/agent-single     568a9a0   M1 单 Agent 闭环
feature/agent-router     6f948cd   M2 路由 MVP
feature/agent-dispatch   7cc213d   M3 route → 工作流 dispatch
feature/agent-eval       00b6dbf   M4 路由协议评估
```

四个分支依次叠放：router 包含 single，dispatch 包含 router，eval 包含 dispatch。

## 已完成

- `agent-task/1` 统一任务对象，explore/review/batch 都写入 `state['task']`；
- `state['limits']` 与 `task['limits']` 同步，resume 从 state 恢复预算；
- batch 候选函数/引用点/汇点地址进入 agent 范围；新 batch 子任务应用配置范围；
- 闸门重试更新 `last_decision`，重试 finish 失败记录 `rejected_finish`；
- resume 走 `apply_handoff`，全拒时写 feedback、轨迹并持久化；
- `agent-route/1`、workflow registry、工具 capability/risk、规则优先 router、澄清和审计；
- `route --write` + `explore/review/batch --route` 的 dispatch 接线；
- `agent_layer/evaluation.py` 固定场景协议评估。

## 验证证据

```text
python -m unittest discover -p "test_*.py"
→ 205 tests OK

git diff --name-only c9f1541..feature/agent-eval -- \
  rule_gate.py study_pipeline.py ctree_taint.py flow_analysis.py \
  keep_rules.py function_keep.py fact_rules.py backward_slice.py
→ 空（规则链零改动）
```

## 合并顺序

```powershell
git switch main
git merge --no-ff feature/agent-single
git merge --no-ff feature/agent-router
git merge --no-ff feature/agent-dispatch
git merge --no-ff feature/agent-eval
python -m unittest discover -p "test_*.py"
```

由于分支是叠放的，直接合并 `feature/agent-eval` 也会带入前三个里程碑；按顺序合并只是让每个 PR 的 diff 更清楚。

## 合并前人工确认

- 是否保留 `agent_gate`、`agent_memory` 默认开启；
- `docs/rule-experiments.md` / `rules/experiments-20261213` 分支是否与本轮 agent 合并分开处理；
- 是否先在真实 AC15 样例上对比 `study` / `batch --method study` 输出，再启用 router 作为默认入口。

## 已知缺口

- `candidate_review` 只有地址时还需要 study dispatch，目前未接；
- `batch --route` 只支持 `--method legacy`；
- `study` / `batch --method study` 的 fact 阶段仍绕过 agent gate；
- 失败工具请求还不能重试；
- 闸门地址来源仍会接受成功反编译文本里的所有 `0x...`；
- 还没有一条命令直通的 `auto` 入口，当前是 `route --write` + `--route` 两步。

## 回滚

- 未合并 main 前：直接删除功能分支即可；
- 合并后：`git revert -m 1 <merge-commit>`，规则文件没有改动，回滚不会影响规则链；
- `runs/agent-memory/` 是本地运行数据，可随时删除。
