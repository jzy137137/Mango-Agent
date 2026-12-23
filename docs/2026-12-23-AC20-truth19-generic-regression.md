# AC20 truth19 回归（通用规则收紧后）

日期：2026-12-23。

用当前通用规则重跑 AC20 truth19 的 19 个候选，参数与原基线一致：
`--depth 3 --max-tools 48 --max-questions 8 --chain-engine auto`，使用 `config.json`
（其中沿用 ac15-api-profile 的 AC20 基线配置）。

- 旧：keep 11、review 1、demoted 5、filtered 2
- 新：keep 11、review 1、demoted 5、filtered 2
- 决策变化：**0**
- 第一次运行中途被一个 IDA 反编译 warning dialog 挡住；点 OK 后从已完成的
  report 继续，最终 19/19 完成

证据：`docs/evidence/2026-12-23-ac20-truth19-generic-regression/summary.json`

至此，三个既有对照都做了回归：

- AC18 v6：keep40 / truth35/35，决策与 v5 一致
- AC15 truth35：32/35 → **33/35**（formSetSafeWanWebMan demoted→keep）
- AC20 truth19：11/19 keep，决策与旧基线一致
