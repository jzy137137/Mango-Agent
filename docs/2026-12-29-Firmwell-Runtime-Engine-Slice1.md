# Firmwell 式运行时引擎第一段：init 执行与进程观测

日期：2026-12-29。上一轮完成了 fwmap 式收据、条件等价性和 rootfs 体检；
本轮开始进入长线目标的主线：Firmwell 式多进程 init / 依赖感知 rehosting。
这是第一段可运行实现，不是“固件通用”或新的固件安全结论。

## 这轮实现了什么

### 1. init 计划：不再只猜单个服务

新增 `mango/dynamic/init_runtime.py` 的 `discover_init_plan`：

- 优先读取 `etc/inittab` 的 `sysinit` 命令，保留带参数的 init 脚本命令；
- 解析 shebang 的可选解释器参数，例如 OpenWrt 的
  `#!/bin/sh /etc/rc.common`，转换成 qemu 能直接执行的
  `/bin/sh /etc/rc.common <script> start`；
- 没有 inittab 时尝试 `etc/rcS` / `etc/init.d/rcS` / `etc/rc.d/rcS`；
- inittab 的 sysinit 目标缺失时，不伪造成功，记录 warning 后回退；
- 只剩 `etc/rc.d/S*` 且存在 `sbin/procd` 时，生成
  `procd` + 按名字排序的 rc.d 步骤；
- 最后回退到 `sbin/procd` / `sbin/init` / `linuxrc` / `sbin/rc`；
- 所有步骤有 `max_commands` 上限，避免对大型 OpenWrt rc.d 无限启动。

可以在不执行任何目标代码的情况下查看计划：

```text
python -X utf8 -m mango.dynamic.init_runtime --rootfs <rootfs> --plan-only
```

对当前 VM 上两份 rootfs 的只读计划结果：

- **M32**：`mode=inittab`，`/usr/etc/rcS`，1 步；
- **GL.iNet Slate 7 Pro**：`mode=procd-rc.d`，先 `/sbin/procd`，再
  `/etc/rc.d/S*`，共 16 步。inittab 里的 `/etc/init.d/rcS S boot`
  目标不存在，plan 记录了 warning 并回退。这个结果只是计划，不是 Slate
  已成功启动的证明。

### 2. 进程/监听/挂载观测

`scan_process_tree` 读取 `/proc`：

- 用 `/proc/<pid>/root` 与目标 rootfs 关联，避免仅按进程名猜归属；
- 保留 ppid/pgid/state/start time/threads/wchan；
- 识别 qemu-*-static 和 qemu-binfmt 包装，还原真正的 target argv；
- 计算 target 二进制在 rootfs 内的 SHA256；
- 从 `/proc/<pid>/fd` 收集文件与 socket inode；
- 从 `/proc/net/{tcp,tcp6,udp,udp6}` 构造监听表，按 socket inode 找到
  owner PID，并保存 listener 的 cmdline、target binary、binary SHA、start time；
- 从 `/proc/self/mountinfo` 记录 rootfs 内部挂载；
- 将状态 Z（未回收僵尸）、D（不可中断等待）、T/t（停止）记录为过程级
  blocker，而不是从 stderr 猜。

这给 fwmap 式“服务身份”提供了可执行的数据：不是只说 80 端口开着，而是
记录是哪个 rootfs 进程、什么启动时间、哪个 target binary、哪个 SHA 在监听。

### 3. InitRuntimeRunner

`InitRuntimeRunner` 复用 `AdapterExecutor` 的 chroot/qemu 启动路径，按计划逐步
执行 `start_process`：

- 每一步后扫描新进程、新监听、新挂载；
- 保留直接子进程的 pid、是否仍在运行、退出码和日志尾部；
- 记录每步 snapshot 与整体 diff；
- 默认退出前清理该 rootfs 的进程；
- 启动时记录 baseline mounts，退出时只卸载 init 新挂载的 rootfs 内部
  mount，按最深路径优先，使用 `umount -l`；
- 保留调用方已有的 proc/sys 等 baseline mounts；
- `keep_running=True` 时不清理，交回调用方。

这补上了第一版 runtime engine 的关键 gap：init 脚本会在 rootfs 内挂载
`/etc`、`/var`、`/dev`、`/tmp` 等 ramfs/tmpfs；如果只杀进程，虚拟机里会残留
大量挂载点。

### 4. 接入真实 adapter 执行结果和 repair blocker

`AdapterExecutor.run` 现在在成功和失败返回中都附带 `runtime` snapshot。
因此一次普通 adapter 启动后，repair loop 可以直接看到它留下的：

- 子进程树和僵尸/阻塞状态；
- 端口监听者及其二进制身份；
- 挂载点；
- 每个进程的文件/socket 描述符。

`runtime_blockers.extract_runtime_blockers` 会优先取 `result.runtime.blockers`
（最多 6 条），再叠加原有 stderr 解析。也就是说，新的 Firmwell 观测已经能进入
Repair prompt，而不是只停留在独立模块里。

## 真实执行验证

在 VM 上使用 **M32 rootfs 的临时副本**（不是任何新固件的验收，也不修改原
rootfs）执行了一次 30 秒 settle 的 init 尝试：

- `mode=inittab`，执行 `/usr/etc/rcS`，`started_steps=1`；
- 进程链中出现 `/bin/sh /usr/etc/rcS`、`/bin/sh /etc/init.d/rc S`、
  `/sbin/udevd -d`、`/usr/sbin/csmanuds`、`commander`、`vlan` 等；
- 最终 snapshot 有 9 个进程、0 个监听；
- init 新创建了 12 个挂载，全部被 runner 释放；退出后检查进程和挂载均无残留；
- 日志出现 `/sys/kernel/debug/hnat/hnat_entry` 不存在、generic netlink
  失败、`/proc/net/vlan/config` 缺失、`ioctl: Function not implemented`、
  `ifconfig: ... No such device` 等错误。

因此这次结果只能说明：**引擎确实执行了 init、观察到了多进程和挂载并完成
清理；目标 HTTP 服务在 30 秒窗口内没有出现监听。** 这个结果是否还能在更长
时间启动、是否被缺少的内核/hnat/VLAN 能力阻断，需要下一段做“等待目标条件 +
根因分析”，不能把它写成“M32 服务无法启动”或“M32 没有漏洞”。

## 验证

- Windows 全量：`Ran 812 tests / OK (skipped=6)`，设置
  `MANGO_AC20_BINARY`；
- VM（POSIX）定向：`tests.test_init_runtime`、`tests.test_runtime_blockers`、
  `tests.test_adapter_executor` 共 42 个测试全部通过；
- 全量日志：`docs/evidence/2026-12-29-firmwell-runtime-v1/windows-full-test.log`；
- VM 日志：`docs/evidence/2026-12-29-firmwell-runtime-v1/vm-targeted-tests.log`；
- M32 30 秒运行动态 JSON：`docs/evidence/2026-12-29-firmwell-runtime-v1/m32-init-runtime-30s.json`；
- M32/Slate init plan：同目录的 `m32-init-plan.json`、`slate-init-plan.json`。

## 仍然缺什么

1. **还没有自动接入新固件主流程**：`InitRuntimeRunner` 目前是独立 CLI + adapter
   运行时观测；`AutoRepairLoop` / `new_firmware_pipeline` 还没有在 adapter 失败后
   自动调用它。这是下一轮最优先的集成点，并且必须配合外层 snapshot。
2. **没有文件系统回滚**：runner 只清理自己启动的进程和新增挂载。init 脚本
   对 rootfs 文件的修改需要调用方用 `DirectorySnapshot` 包住，独立 CLI 执行前
   应使用 rootfs 副本。
3. **没有 PID 命名空间 / PID1 语义**：`procd`、BusyBox init 和 respawn 逻辑
   在非 PID1 下可能表现不同；M32 的 rcS 已经能跑出一部分链，但不能据此说
   OpenWrt procd 被正确 rehost。
4. **没有真正的目标等待条件**：目前是固定 settle 窗口，不是等目标端口/文件/
   进程完成；30 秒无监听不能自动等价于 blocker，更不能等价于漏洞结论。
5. **没有根因修复**：进程状态、挂载、日志已经可观测，但还没有把
   “缺 hnat / netlink / VLAN 设备”分类成 FirmCure 式单点干预并自动修复。
6. **网络接口/内核状态清理未覆盖**：进程和挂载清理已验证，但 init 脚本创建的
   网络接口、sysctl、内核模块不属于本轮清理范围。
7. **service identity 还没成为最终裁决门槛**：listener 身份已经记录在
   AdapterExecutor 的 runtime 中，但动态请求目前仍主要按 host/port 检查，
   还没有强制确认“请求打到的是这个 PID/这个 binary”。

下一轮应把 init runtime 作为 repair loop 的可选 attempt/probe 接进去，配合
外层 snapshot 和真正的“等待服务/目标文件出现”，再对失败日志做结构化的
资源级 blocker。FirmAgent 的覆盖引导 request fuzzing 和 LLM taint 仍排在
运行时底座之后。
