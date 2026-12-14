# 已有工具覆盖：endpoint / auth / flow / backward（2026-12-14）

## 新增 adapter

| 工具 | 背后已有模块 | 作用 |
|---|---|---|
| `map_endpoints(address)` | `endpoint_analysis` | 提取 `websFormDefine` / `websUrlHandlerDefine` 等端点映射 |
| `auth_profile(address)` | `auth_catalog` | 查找 handler 内是否有鉴权动作 |
| `flow_chains(address)` | `flow_analysis` | 有界 may-flow 候选链 |
| `backward_slices(address)` | `backward_slice` | 从危险 sink 反向切源变量 |

这四个都是只读 adapter，复用已有模块，没有重新写分析算法。

注册位置：

```text
analysis_tools.TOOLS / execute
gate.ADDRESS_TOOLS
route.CORE_TOOLS / TOOL_CAPABILITIES
agent 提示词
测试
```

默认工具面从 15 增加到 19；review/batch 从 12 增加到 16。

## 真实 IDA 冒烟

对 `formWriteFacMac @ 0x451a8`：

```text
map_endpoints：0
auth_profile：null
backward_slices：2
flow_chains：0
```

没有异常，说明四个 adapter 都能连接真实 IDA/已有模块。

## 在线 agent 使用验证

运行：

```powershell
python agent.py auto "先用 map_endpoints、auth_profile、flow_chains、backward_slices 复核 formSetSambaConf，再用 extract_chains/classify_source/entry_role 给 findings" `
  --binary <httpd> --seed 0xa5528 --objective accurate --plan
```

结果：

```text
运行目录：runs/explore-20261214-171004-910acf
status：completed
round：7
tool_calls：17
review：supported
```

模型实际调用了完整的新工具集合：

```text
map_endpoints(0xa5528)
auth_profile(0xa5528)
flow_chains(0xa5528)
backward_slices(0xa5528)
extract_chains(0xa5528)
classify_source
entry_role
```

结论：

```text
formSetSambaConf 是 handler，
sub_2BA8C = request_getter，
usbName 请求值进入 doSystemCmd 的命令构造，
extract_chains / flow_chains 都有候选链，
但 doSystemCmd 是导入 thunk，端点和鉴权上下文未完全闭合。
→ supported（静态风险假设）
```

## 验证结果

```text
274 tests OK
```

这次直接验证了老师目标中的“模型主动调用别人开发好的工具”：

```text
不是只调用 IDA 低层工具，
而是调用了 endpoint / auth / flow / backward 这些已有分析能力。
```

## 仍然存在

- 这四个工具还没有各自的在线专项评估；
- `flow_chains` 对有递归/大函数可能较慢，需要预算上限；
- 端点和鉴权结果仍是“证据/候选”，不等于完整可达性证明；
- Mango 全量仍然慢；
- agent 结果仍未与规则 keep 合流。
