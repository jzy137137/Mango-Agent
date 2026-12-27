# FirmAgent-style sink distance：propagation-based priority proxy

日期：2026-12-27。

## 背景

FirmAgent 用 CFG 的 structural depth + 到 sink 的最短距离来给 mutation 排序。当前
Mango 的 report 有 flow.chains[].propagation 的 statement 索引，但没有完整 CFG
edges，所以先实现一个确定性的 proxy：

`mango/dynamic/path_priority.py`

- source/sink statement index gap（sink>=source 时）
- guard 中 && / || 条件数
- propagation hops
- `score = 1 / (1 + distance_proxy + guard_conditions)`
- 缺失 index 时用 propagation hops 做 fallback
- 明确标注 method=`propagation-distance-proxy` 和 limitations，不冒充完整 CFG

接入：
- `dynamic_coverage_feedback.run_for_folder(..., prioritize=True)`：
  按 priority score 降序处理 chain
- chain doc 增加 `priority` 字段
- `auto_loop` 调 coverage feedback 时传 prioritize=True

测试：
- tests/test_path_priority.py 3 个（score/distance/fallback/rank）
- tests/test_dynamic_coverage_feedback.py 新增 prioritize ordering 测试
- 全量 604 passed / 4 skipped
