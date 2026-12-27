# oracle 显式携带 input dependency / path priority

日期：2026-12-27。

`auto_loop.oracle_for_dynamic(dynamic, reachability, coverage=None)` 现在把
coverage-feedback chain 的：

- `input_dependency`（differential coverage input-sensitive 信号）
- `path_priority`（sink distance proxy）

attach 到每条 oracle verdict 上。

`run_for_folder` 调用时传入 coverage document。verdict 判定仍只由
classify_attempt（响应 + reachability）决定，不把 input_dependency 当成 crash 或
sink-reached 证据。

测试：test_auto_loop 的 oracle test 断言 input_dependency/path_priority 出现且
valid_for_no_crash 语义不变。全量 613 passed / 4 skipped。
