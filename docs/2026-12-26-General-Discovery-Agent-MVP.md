# General Discovery Agent MVP — 通用探索层

日期：2026-12-26。

## 目的

前一阶段 RuntimeAgent 的 9 个 action / probe / 描述仍是人工为 LN1400 写的。
本层开始去掉这个人工 adapter：只给未解包 rootfs 和通用只读工具，让本地模型自己探索，
最终输出一个 `adapter` 草案（goals / probe / actions）。

## 新增 `mango/dynamic/discovery_agent.py`

### DiscoveryWorkspace（只读、rootfs 限定）

提供给模型的工具：

- `list_dir{rel,limit}`
- `stat_path{rel}`（lstat：type/size/symlink target）
- `read_text{rel,offset,limit}`
- `find_files{pattern,limit}`
- `search_text{pattern,glob,limit,ignore_case}`

安全边界：

- 所有路径必须是 rootfs 内相对路径；绝对路径/`..` 越界拒绝
- `read_text` 解析符号链接后检查仍在 rootfs 内；逃逸的 symlink 拒绝
- 每个工具结果有 limit；不提供 shell、不提供写文件工具
- `emit_adapter` 只做 schema 校验（name/goal/probe/actions 非空），不执行模型提出的动作

### DiscoveryAgent 循环

每轮把 top-level 列表、最近 5 条 trace、目标发给本地模型；模型只回一个 JSON：

```json
{"tool":"read_text","args":{"rel":"etc/system_defaults"},"reason":"find admin defaults"}
```

或：

```json
{"tool":"emit_adapter","args":{"adapter":{...}}}
```

输出 `status=adapter_proposed` + validated adapter + trace；预算耗尽/model error 均有明确 status。

## 单测

`tests/test_discovery_agent.py` 5 个：
- list/stat/read/search/find
- 路径越界拒绝
- 假模型工具循环 → emit adapter
- malformed adapter 后下一轮继续
- validator

全量：**465 passed / 2 skipped**。

## 尚未完成（下一轮）

- 尚未用真实 7B 在干净 rootfs 上运行 DiscoveryAgent
- 输出的 adapter 只是提案，尚未由通用 executor 自动执行/验收
- 还没有把 `DiscoveryAgent` 产出的 adapter 自动转成 `RuntimeAction` 并跑通
- 仍需要验证“新固件无需人工 action 表”的实际成功率
