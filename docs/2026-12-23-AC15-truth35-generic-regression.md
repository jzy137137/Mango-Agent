# AC15 truth35 回归（通用规则收紧后）

日期：2026-12-23。

为了确认去掉全局 `GetValue` out_sink、加上 numeric/deep wrapper/copy_wrappers 等
通用规则后，没有破坏既有 AC15 基准，重新在 AC15 `httpd` 上跑了 truth35 的
全部 35 个候选（`config.json` + `data/ac15-api-profile.json`，
`--depth 3 --max-tools 48 --max-questions 8 --chain-engine auto`）。

结果：

- 旧：keep 32、unresolved 1、demoted 2
- 新：**keep 33、unresolved 1、demoted 1**
- 唯一变化：`formSetSafeWanWebMan` demoted → keep
  - 该函数也是 AC18 的 CVE-2024-33835；deep_verified wrapper 参数位置修复
    同样让 AC15 获益
- 仍非 keep：
  - `formQuickIndex` unresolved（AC15 profile 没有 AC18 的 `copy_wrappers`）
  - `fromWizardHandle` demoted
- 没有退化；AC15 truth 从 32/35 提升到 **33/35**

证据：`docs/evidence/2026-12-23-ac15-truth35-generic-regression/summary.json`

AC20 的全量 truth19 回归还没重跑。
