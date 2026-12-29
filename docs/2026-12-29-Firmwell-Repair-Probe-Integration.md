# Firmwell init probe 接入 AutoRepairLoop（第二轮）

日期：2026-12-29。第一轮已经把 init runtime 引擎做出来并验证了进程/挂载清理；
这一轮把它真正接进失败修复循环，而不是停留在独立 CLI。

## 这轮实现了什么

### 1. AutoRepairLoop 自动触发 init probe

`AutoRepairLoop` 新增：

```text
init_runtime_probe=False
init_probe_fn=None
init_probe_timeout=8.0
init_probe_settle=2.0
init_probe_max_commands=8
```

行为：

- 默认关闭（避免所有旧单测/调用方被隐式改变）；
- 开启后，在一个 adapter 尝试失败、且后面还有 repair 轮次时执行**一次**；
- 同一个 loop 内不会每轮重复执行；
- 首个 adapter 直接 accepted 时不执行；
- 本地模式通过 `run_with_snapshot`；
- SSH 模式通过远程 CLI `--snapshot` 执行，由 pipeline 注入
  `init_probe_fn`；
- probe 结果压缩后进入 repair prompt，同时记录在
  `trace[*].init_runtime` 和精简的 `repair_history[*].init_runtime`。

### 2. run_with_snapshot：文件系统也回滚

新增 `mango.dynamic.init_runtime.run_with_snapshot`：

1. 先尝试释放 rootfs 的 proc/sys 挂载，避免把 host `/proc` 复制进快照；
2. 用 `DirectorySnapshot` 创建临时 rootfs 快照；
3. 运行 `InitRuntimeRunner`（进程和新挂载由 runner 自己清理）；
4. 恢复 rootfs 文件；
5. 删除临时快照目录。

CLI 新增 `--snapshot`，与 `--keep-running` 互斥；自动 probe 使用这条路径。

### 3. 远程 probe

`new_firmware_pipeline` 新增 `_make_remote_init_probe`，在 VM 上执行：

```text
python3 -B -m mango.dynamic.init_runtime \
  --rootfs <remote_rootfs> --settle 2 --max-commands 8 \
  --snapshot --json-out /tmp/mango-new-firmware-init-probe.json
```

远程 probe 结束后会清理 probe 的临时文件和上一次 adapter attempt 的
`rootfs.snapshot`。SSH `AutoRepairLoop` 默认开启 init probe，但会通过
`init_probe_fn` 在远端执行，不发生本地 rootfs 误判。

### 4. repair prompt 与结果证据

`build_repair_messages` 新增 `init_runtime` 输入；system prompt 明确说明：

- 这是固件自己的 init 链的有界真实执行；
- 进程、listener、blocker 是证据；
- 没有 listener 只是 runtime 观测，不是漏洞裁决；
- probe 使用临时快照并会恢复，probe 的 PID/listener 不代表当前仍在运行的服务。

`new_firmware_runner` 和 `new_firmware_pipeline` 在成功/失败结果里都会保留
`init_runtime_probe` 摘要，便于后续证据审阅。

### 5. 条件等价性也记录 probe 开关

`run_conditions` 的 canonical inputs 新增
`init_runtime_probe_enabled`。新 pipeline 结果会写
`pipeline.init_runtime_probe_enabled`。这样比较两个动态结果时，能看出是否
打开过 init probe；旧结果缺少此字段会按 `unknown_conditions` 处理，而不是
假装条件相同。

CLI 可关闭：

```text
python -m mango.dynamic.new_firmware_pipeline ... --no-init-runtime-probe
```

## 真实验证

在 VM 上用 M32 rootfs 的临时副本执行了自动 probe 使用的 `--snapshot` 路径：

- `settle=2`、`max-commands=8`；
- init 计划为 inittab `/usr/etc/rcS`；
- 执行途中观察到 2 个进程（比上一轮 30 秒窗口少，符合短窗口预期）；
- 没有 target listener；
- init 创建了 12 个挂载，全部被释放；
- `snapshot.restored=true`；
- 运行后没有残留进程、没有残留挂载、没有残留
  `/tmp/mango-init-snapshot-*` 目录。

随后从 Windows host 通过真实 `SSHRemote` 调用了 pipeline 的
`_make_remote_init_probe`，目标同样是 VM 上的 M32 临时副本：

- 远程 sudo 命令、`--snapshot`、JSON 回传和远端临时文件清理全部跑通；
- 结果为 `observed`、`started_steps=1`、0 个 listener；
- 12 个 init 挂载全部释放，`snapshot.restored=true`，运行后无残留进程/挂载；
- 这验证了远程 probe wrapper，但还没有让完整 AutoRepairLoop 在真实失败
  adapter 上走完一次 LLM 修复循环。

这验证了“执行 probe → 收集证据 → 恢复 rootfs”的自动 repair 基础路径。它
仍不是新固件验收，也不是固件安全结论。

## 验证结果

- Windows 全量：`Ran 816 tests / OK (skipped=6)`，设置
  `MANGO_AC20_BINARY`；
- VM（POSIX）定向：`105 tests / OK`；
- 证据：
  - `docs/evidence/2026-12-29-firmwell-repair-probe/windows-full-test.log`
  - `docs/evidence/2026-12-29-firmwell-repair-probe/vm-targeted-tests.log`
  - `docs/evidence/2026-12-29-firmwell-repair-probe/m32-init-runtime-snapshot.json`
  - `docs/evidence/2026-12-29-firmwell-repair-probe/remote-init-probe-check.json`

## 仍然缺什么

1. **第 2 轮结束时自动 probe 还是固定 2 秒 settle**：第 3 轮已补上从 adapter
   推导的目标端口/路径等待；固定短窗口的无 listener 只能算环境观测，详见
   `docs/2026-12-29-Firmwell-Target-Wait.md`。
2. **init probe 不会直接生成 adapter**：它目前是 LLM 的证据输入，不是
   FirmCure 式自动单点修复；还没有把“缺 hnat/netlink/VLAN”转成可验证干预。
3. **没有 PID1 / PID namespace 语义**：procd、respawn、BusyBox init 仍可能在
   非 PID1 下表现不同。
4. **清理范围仍有限**：文件系统、进程、挂载会恢复；网络接口、sysctl、内核
   模块状态不在清理范围。
5. **完整 AutoRepairLoop 还没有在真实失败 adapter 上跑完一轮 LLM repair**：
   远程 probe wrapper 已通过真实 SSH 验证，但还需要把它放进一次真实 SSH
   pipeline 的失败路径，确认 prompt、下一轮修复和最终结果都闭合。
6. **service identity 尚未成为访问门槛**：listener 的 PID/SHA 已在 probe 和
   adapter runtime 中，但动态请求仍按 host/port 为主。

下一轮优先补目标条件等待和依赖根因分类（把 init runtime 的进程/挂载/日志
与 runtime_probe 的候选步骤连接），再让完整 SSH 失败路径端到端跑通。
