# FirmCure A.P.I 第一段：structured context

日期：2026-12-28。

## 实现

- 新增 `mango/dynamic/structured_context.py`
  - `classify_startup_line(line)`: service_critical / hardware / neutral
  - `build_structured_context(staged, script_text)`：
    - service_script / architecture / service_binary / library_paths / config_files /
      runtime_dirs / service_entrypoints
    - startup_classification（每行 class）
    - service_critical
    - suppression_manifest（hardware 行，带 reason）
- `StagedDiscoveryAgent.run()` 会把 `structured_context` 挂到 result 上
- 分类规则：service keyword 优先于 hardware keyword；注释与空行 neutral
- 测试：`tests/test_structured_context.py` 3 个 + staged test 断言；全量 560 passed

## 说明

这是 deterministic small slice，不是完整 A.P.I；suppression manifest 目前只记录
hardware keyword 分类，下一步才会让 adapter composer / executor 使用这个 context。
