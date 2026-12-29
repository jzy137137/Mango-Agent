# Firmwell init probe 的目标条件等待（第三轮）

日期：2026-12-29。第二轮把 init probe 接进了 AutoRepairLoop，但 probe 只等固定
2 秒，完全没有使用失败 adapter 自己声明的服务就绪条件。这一轮补上真正的
target wait。

## 这轮实现了什么

### 1. 运行时条件等待

新增 `wait_for_runtime(rootfs, conditions, timeout, match, poll, scan)`：

- `kind=port`：在 runtime snapshot 的 listener 中寻找目标端口；
  wildcard bind（`0.0.0.0` / `::`）可以匹配指定 host，
  `localhost` / `127.0.0.1` 也能匹配 loopback listener；
- `kind=path`：在 rootfs 内实际检查目标文件/socket 是否出现；
- 支持 `match=any|all`、轮询间隔、总超时；
- 返回 `satisfied`、每个条件的检查结果、poll 次数、耗时和最后一个
  runtime snapshot；
- 超时返回 `satisfied=false` 和最后快照，不会把 2 秒或 20 秒窗口的空结果
  说成“固件没有监听”。

### 2. InitRuntimeRunner 真正等待

`InitRuntimeRunner.run` 新增：

```text
wait_for=[{"kind": "port", "port": 80, "host": "192.168.0.1"}]
wait_timeout=20.0
wait_match="any"
```

所有 init 计划步骤执行完后，在清理之前等待目标条件。最终 snapshot、wait
结果和 `new_pids_overall/new_listeners_overall` 都来自等待后的状态。

`run_with_snapshot` 也把这些参数传给 runner；CLI 新增：

```text
--wait-port 80
--wait-host 192.168.0.1
--wait-path /var/run/service.sock
--wait-timeout 20
--wait-match any|all
```

### 3. 从失败 adapter 自动推导等待目标

AutoRepairLoop 的 `_init_wait_conditions` 按优先级读取当前 adapter：

1. `wait_port` 步骤；
2. `wait_path` 步骤；
3. `http_request` 步骤，端口缺省按 80。

第一个 readiness 条件作为 init probe 的 wait 目标，构造
`[{"kind":"port",...}]` 或 `[{"kind":"path",...}]`。

本地 probe 通过 `run_with_snapshot(... wait_for=...)`；远程 probe 通过
`_make_remote_init_probe` 把 `--wait-port/--wait-host/--wait-path/
--wait-timeout` 转成 VM CLI 参数。probe 的 compact 结果新增 `wait` 字段，
并进入 repair prompt。

### 4. Repair prompt 的语义约束

repair system prompt 现在明确：

- `init_runtime.wait.satisfied=false` 只表示该 probe 窗口内没有出现目标；
- 不是固件安全/不安全的结论；
- 仍必须结合 process/listener/mount、日志和正式 acceptance 判断。

## 真实验证

在 M32 的临时 rootfs 副本上执行：

```text
init_runtime --rootfs <copy> --settle 2 --max-commands 8 \
  --snapshot --wait-port 80 --wait-host 192.168.0.1 \
  --wait-timeout 3
```

结果：

- `mode=inittab`，`/usr/etc/rcS` 被执行；
- `wait.requested=true`，条件为
  `{"kind":"port","port":80,"host":"192.168.0.1"}`；
- `wait.satisfied=false`，`polls=6`，`elapsed=3.3s`；
- 最终 0 个 listener，12 个 init 挂载全部释放，snapshot 恢复；
- 退出后无残留进程、挂载或临时快照。

随后从 Windows host 用真实 `SSHRemote` 调用
`_make_remote_init_probe` 并传入同一 wait 条件：

- 远程命令成功执行并回传 JSON；
- `wait.satisfied=false`，`polls=7`，`elapsed=3.4s`；
- `snapshot.restored=true`，12 个挂载释放；
- 无残留进程/挂载。

这验证了 target wait 的本地和远程路径，也验证了失败等待期间不会泄漏进程或
挂载。M32 在 3 秒窗口内没有出现 80 端口，仍是环境观测，不是漏洞结论。

## 验证结果

- Windows 全量：`Ran 820 tests / OK (skipped=6)`；
- VM（POSIX）定向：`109 tests / OK`；
- 6 case 仍来自上一轮证据；本轮改动没有进入
  `case_runner` / `auto_loop` 的实际执行路径，因此未重跑。
- 证据：
  - `docs/evidence/2026-12-29-init-runtime-wait/m32-init-runtime-wait.json`
  - `docs/evidence/2026-12-29-init-runtime-wait/m32-init-runtime-wait.stdout`
  - `docs/evidence/2026-12-29-init-runtime-wait/remote-init-probe-wait.json`

## 仍然缺什么

1. **等待条件只取失败 adapter 的第一个 readiness 目标**：没有检查 adapter
   的全部 `wait_port/wait_path/http_request` 约束，也没有做多目标联合等待。
2. **第 3 轮结束时监听身份还没有成为等待门槛**：第 6 轮加入
   `fresh_listener` 与 matched listener owner/inode/SHA 证据，第 7 轮加入
   expected binary path/SHA 匹配；仍未把身份纳入动态请求裁决，详见
   `docs/2026-12-29-Expected-Service-Identity.md`。
3. **第 3 轮结束时 wait 之后还没有根因分类**：第 4 轮已新增结构化
   blockers（layer/tier/roadblock）和 intervention candidates；还没有把
   blocker 自动应用到 repair loop，详见
   `docs/2026-12-29-Firmwell-Structured-Blockers.md`。
4. **没有 PID1 / PID namespace**：procd、respawn 和 BusyBox init 仍可能在
   非 PID1 下表现不同。
5. **网络接口/sysctl/内核状态未清理**：文件、进程、挂载可恢复，但这些系统
   状态不在清理范围。
6. **完整 SSH AutoRepairLoop 失败修复闭环仍未在真实固件上跑完一轮**：
   远程 wait-aware probe wrapper 已实际验证，但还需要真实失败 adapter 的
   LLM 下一轮修复和接受证据。
7. **条件 digest 只记录 `init_runtime_probe_enabled`**：wait timeout、
   max_commands、settle 和 probe 版本的差异还没有进入 canonical conditions；
   两个 probe 配置不同的运行目前仍可能被当成相同条件。

下一轮应优先把 wait 超时与 init 日志/进程/挂载状态整理成结构化 blocker，并
尝试生成单点 runtime 干预；同时补 service identity 对 listener 的强制校验。
