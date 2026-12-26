# Firmwell-style blocked_by：运行时阻塞资源/进程定位（第一段）

日期：2026-12-27。目标：借鉴 Firmwell 的阻塞进程/资源定位思路。

## 实现

新增 `mango/dynamic/runtime_blockers.py`：

```python
extract_runtime_blockers(result) -> [{"kind", "resource", "evidence"}]
```

从执行结果最后 history / warnings / process_tails 解析：

| kind | resource 例子 |
|---|---|
| missing_path | `/dev/nvram` |
| executable_missing | `/usr/sbin/httpd` |
| waiting_port | `tcp:127.0.0.1:80` |
| port_in_use | `port:80` |
| blocked_process | `/sbin/httpd`（TimeoutExpired） |
| path_type_conflict | `/var/run/httpd.pid` |
| permission_denied | path |
| no_space | disk |
| unclassified | 兜底 |

接入点：

- `deepseek_analyst.compact_result()` 加入 `blockers`
- `repair_loop.build_repair_messages()` 的 `execution_result` 加入 `blockers`
- 测试：`tests/test_runtime_blockers.py`（6 个）

## 验证

- `python -X utf8 -m unittest tests.test_runtime_blockers` → 6 passed
- 全量 557 passed / 4 skipped
