# 登记的动态观察

每个 JSON 描述一种在支持档案服务启动后执行的观察，供
`profile_health` / `login_observe` 和 `observe --profile auto` 使用。观察记录
只描述一次受控运行，不改变静态规则或安全判词。

## 常用字段

- `id` / `title` / `profile`：观察标识及对应的服务档案名。
- `binary` / `sha256`：目标程序相对路径和构建摘要，只有摘要匹配才会选中。
- `operation`：要执行的操作（目前为 `login`），包括 `path` 和
  `success_marker`。`success_marker` 只用于说明是否到达登录后的页面，不能证明
  认证成功。
- `log.source` / `log.fields`：要读的日志源和需要检查遮盖情况的字段。
- `coverage` / `notes`：覆盖范围和限制。
- 资源观察使用对应的服务档案 `checks` 与资源一致性结果；登录/日志观察结果写入
  `health.json` 的 `observation`，并附带脱敏的 `log.evidence_lines`。

## 已登记项

- `dir816la1-resource.json`：DIR-816L A1 的网页资源一致性观察。
- `dir615c2-login.json`：DIR-615C2 的管理员登录请求与系统日志观察。

`observe --profile auto` 会先按目标程序 SHA-256 查找这里的登记观察；只有唯一
档案/观察时直接执行，多条时在 `observations/<id>/` 下逐条执行并生成汇总。
每条观察单独启动服务、单独判定，不会只跑第一条，也不会把未完成观察说成
`no_event`。

同一个档案下可以登记多条登录/日志观察并指向不同的 `log.source`；它们会按各自
`id` 分别执行、分别保存证据和结果。
