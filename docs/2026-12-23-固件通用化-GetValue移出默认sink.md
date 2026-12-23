# 固件通用化：GetValue 从全局默认 out_sink 移回 per-firmware profile

日期：2026-12-23。

## 问题

之前为 CVE-2026-154141 的漏报修复，在 `mango/analysis/flow_analysis.py` 里把
`OUT_SINKS = {'GetValue': 1}` 放进了全局默认。这样所有固件只要出现同名
`GetValue`，都会无条件被当成无界 out-param sink。

这是一个 Tenda 的 API 语义，不是 libc 通用语义；同名函数在其他固件可能是
安全的，甚至根本不存在。AC18 的特化不能污染所有固件。

## 修改

- `flow_analysis.OUT_SINKS` 改为空 dict（全局无默认 out_sink）
- `statement_taint` 仍保留：
  - 从 `profile.get("out_sinks")` 合并
  - 配合 `profile.get("configuration_writable_keys")` 控制哪些配置键可视为外部可写
- AC18 本来就有 `data/tenda-ac18-api-profile.json`：
  - `out_sinks.GetValue = 1`
  - `configuration_writable_keys.GetValue = adv.ddns1.*, wan.ipv6.en`
  - `copy_wrappers.sub_4F87C = {source_index:0,destination_index:1}`
  - 所以 AC18 的行为不变，但绑定从 engine 默认变成了 firmware profile

## 测试

- 更新 `test_getvalue_out_source_also_emits_an_out_param_sink`，显式传 profile 的
  `out_sinks.GetValue`
- 新增 `test_getvalue_out_sink_requires_firmware_profile`：
  没有 profile 时不再默认生成 GetValue out-sink 链
- 全量离线测试：**370 passed，2 skipped**
- 在 AC18 profile 下重跑 `formGetSysToolDDNS`（0x77c84）复验：仍是 keep，
  keep 5 条链、2 个 dynamic_queue，说明 profile 驱动的结果保留

## 通用性约定

- engine 不包含 AC18 的函数名、地址或配置键
- 固件事实只放：
  - `data/<firmware>-api-profile.json`
  - `hooks/<firmware>-*.json`
  - 固件候选/truth/证据目录
- 新增规则必须在无固件名、无地址的 synthetic test 上通过；
  固件 profile 只提供 reviewed facts

后续可继续给 `copy_wrappers` 加通用手写复制循环自动识别，减少逐固件人工项。

## 全量回归结果（full-static-v6）

清空 engine 默认后再次完整跑 AC18 333：

- keep 40、review 70、demoted 63、filtered 11、unresolved 149
- 与 v5 决策差异 0
- AC15 truth 35/35
- 总链 1822、keep 链 215、queue 66
- 唯一非决策差异：formSetClientState keep_count 4→5

这验证了 AC18 的 GetValue out-sink 结果现在完全来自 profile，而不是
engine 全局默认。
