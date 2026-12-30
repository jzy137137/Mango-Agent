# Firmwell init probe：结构化 blocker 与运行层边界（第四轮）

日期：2026-12-29。第三轮让 init probe 能等待 adapter 的目标端口/路径，但等待
超时后只有一个 `satisfied=false`，日志里的 hnat / netlink / VLAN / 设备错误
还没有进入结构化证据。这一轮把 process、wait 和 init 日志统一成 blocker，
并区分 user-space 可尝试项与 kernel/driver tier B 边界。

## 这轮实现了什么

### 1. 新的 init_runtime_blockers

新增 `mango/dynamic/init_runtime_blockers.py`：

- 从 wait 结果提取 `wait_timeout`；
- 从 final runtime 提取 Z/D/T 过程级 blocker；
- 从每一步 init 日志提取 blocker；
- 复用原有 `runtime_blockers` 的 missing path / missing loader / nvram /
  mtd / cfmd 等解析；
- 增加 init 日志常见的新类别：
  - 反向写法的 `no such file or directory: /path`；
  - `generic netlink` 失败；
  - `Function not implemented`；
  - `/proc/net/vlan/config` 与 8021q 模块缺失；
  - `interface X does not exist` / `SIOCSIFHWADDR|SIOCGIFFLAGS: No such device`；
  - depmod 找不到 `/lib/modules/...`；
  - mount point not mounted / bad option。

每个 blocker 都有：

```text
kind / resource / evidence / source
layer: runtime | user_space | device_or_kernel | kernel_or_driver
tier_hint: A | A_or_B | B
roadblock: Greenhouse 风格 roadblock（可映射时）
requires_tier_b: bool
```

并计算 `blocker_summary`（总量、按 layer/tier/kind 计数、tier B 数量）。

### 2. 单点干预候选，而不是伪造内核修复

`suggest_init_interventions` 输出：

- user-space blocker 若存在对应 Greenhouse/FirmCurE 干预目录项，给出
  `action=consider_intervention` 及 `intervention_id`、mode、step kinds；
- A_or_B 项带 caveat，要求最多尝试一个 user-space 干预并复验；
- kernel/driver tier B 项汇总为
  `action=escalate_tier_b`，明确不能靠编造 adapter 步骤修复。

当前目录映射例子：

- user-space missing path → `GH-02-missing-file`；
- 缺失设备文件 → `GH-13-device-files`；
- 缺失网络接口 → `GH-08-network-interface`（A_or_B 时带 caveat）；
- netlink / VLAN 模块 / 驱动 debugfs / 宿主 kernel modules / mount failure →
  tier B escalation，而不是强行 `write_text`。

### 3. InitRuntimeRunner 输出结构化证据

`InitRuntimeRunner.run` 在最终 snapshot 和 wait 后计算：

```text
blockers
blocker_summary
intervention_candidates
```

`compact_result` 会保留这些字段给 repair prompt，不再只保留
`final_runtime.blockers`。

### 4. 捕获更完整的 init 日志

`AdapterExecutor.process_tails` 增加可选 `limit`（默认仍为 800）；
InitRuntimeRunner 使用 `limit=8000`，避免只看 800 字符时丢掉 init 链中间
的缺失设备/模块错误。Repair prompt 的 compact log 仍只保留 600 字符。

### 5. Repair prompt 的运行层约束

system prompt 明确要求：

- 使用 `init_runtime.blockers` 与 `intervention_candidates`；
- `kernel_or_driver` / tier B 是运行层边界，不是用 adapter 伪修复的对象；
- user-space 候选只能作为单点尝试，必须复验；
- `wait.satisfied=false` 仍是 probe 窗口事实，不是固件安全结论。

## 真实执行验证

在 M32 rootfs 临时副本上执行 `--snapshot --wait-port 80 --wait-host
192.168.0.1 --wait-timeout 3`，并分别使用 2 秒和 30 秒 settle：

- **2 秒窗口**：只有 `wait_timeout` 一条 blocker；init 日志尚未出现 kernel 错误；
- **30 秒窗口**：得到 14 条 blocker：
  - `wait_timeout`：1；
  - `kernel_or_driver` tier B：8；
  - `/dev/mf_dev`、`/dev/mtd3`、`eth0.1`、`eth0.3`、`eth0.4` 等
    device_or_kernel A_or_B：5；
  - tier B 类别包括 generic netlink、Function not implemented、8021q、
    `/sys/kernel/debug/hnat/hnat_entry`、`/lib/modules/...`、mount failure 等；
  - 生成候选：
    - `GH-13-device-files`（设备文件，A_or_B，带 caveat）；
    - `GH-08-network-interface`（以 `eth0.1` 为例，A_or_B，带 caveat）；
    - `escalate_tier_b`（汇总 8 个 kernel/driver blocker）。
- 两次都验证了 snapshot 恢复和 12 个挂载释放；退出后没有残留进程/挂载。

M32 的 30 秒 `hnat/netlink/VLAN` 错误仍是由“缺失的宿主/内核能力”产生的
runtime 观测，不能直接说成目标服务不可启动，也不能直接说成漏洞。但它足以说明：
继续在 qemu-user 里加普通 adapter 步骤不是正确方向，部分 blocker 需要
qemu-system/参考板或专门设备层。

## 验证结果

- Windows 全量：`Ran 825 tests / OK (skipped=6)`；
- VM（POSIX）定向：`114 tests / OK`；
- 6 case 未重跑；本轮改动没有进入 `case_runner` / `auto_loop` 路径；
- 证据：
  - `docs/evidence/2026-12-29-init-runtime-blockers/m32-init-runtime-blockers-30s.json`
  - `docs/evidence/2026-12-29-init-runtime-blockers/m32-init-runtime-blockers.json`
  - `docs/evidence/2026-12-29-init-runtime-blockers/windows-full-test.log`
  - `docs/evidence/2026-12-29-init-runtime-blockers/vm-targeted-tests.log`

## 仍然缺什么

1. **分类是模式启发式，不是真正的依赖图根因**：`generic_netlink_unavailable`
   与 `missing_kernel_module` 等只是日志事实；不能保证它们就是目标服务未
   监听的唯一原因。
2. **第 4 轮结束时候选干预不会自动应用**：第 5 轮对 `/dev/mtd*` 和
   `/dev/mf_*` 缺失增加了单个确定性 `write_text` 尝试，其他候选仍由 LLM
   判断；详见 `docs/2026-12-29-FirmCure-Deterministic-Intervention.md`。
3. **A_or_B 可能误判**：例如 `eth0.1` 的 GH-08 候选需要 VLAN/kernel 支持，
   不能仅靠 `ensure_dummy_interface` 保证；这也是为什么候选带 caveat。
4. **没有接入 runtime_probe 的确定性步骤生成**：`init_runtime.blockers`
   与 `runtime_probe_agent` 的候选还没有统一/去重。
5. **service identity 仍未成为 wait 门槛**：端口匹配尚未强制要求 listener
   的 PID/start time/binary SHA 来自本轮 probe。
6. **没有 PID1 / PID namespace**，网络接口/sysctl/kernel 状态未清理。
7. **完整 SSH AutoRepairLoop 失败修复闭环仍未在真实固件上走完**：远程 probe
   wrapper 已实际验证，但还没有让真实失败 adapter 的下一轮修复和接受证据
   端到端闭合。
8. **conditions digest 仍只记录 probe 开关**：wait timeout、max_commands、
   settle 和日志 capture 设置没有进入 canonical conditions。

下一轮应优先把 blocker 与 runtime_probe 的确定性候选合并，尝试一个可回滚的
单点 user-space 干预并复验；对于 tier B，明确切换到整机/参考板路线，而不是
继续堆 adapter 步骤。

## 后续更新（Round 38，2026-12-30）

`missing_loader` / `missing_library` 不再只有分类：

- 新增纯 Python ELF interpreter/DT_NEEDED 依赖闭包审计
  (`mango/dynamic/elf_dependencies.py`)；
- 当所需库存在于同一 rootfs 的其他目录时，`deterministic_init_steps` 可生成
  symlink replay 步骤，并由 `repair_loop` 传入 rootfs/limit 自动尝试；
- 真实 M32/DIR-615 rootfs 闭包审计均为 0 missing；受控把 DIR-615 的
  `libnvram.so` 移到 `/opt/lib` 后，真实 qemu loader 从
  `can't load library`（rc=16）变为加载后运行到 timeout（rc=124），
  loader 报错消失；
- 仍不覆盖 RPATH/RUNPATH、`ld.so.cache`、`LD_PRELOAD`、dlopen 插件、真正
  缺失库的跨 rootfs 注入，也没有真实 LLM repair loop 的天然缺库案例。

详见 `docs/2026-12-30-Firmwell-ELF-Dependency-Replay.md` 与
`docs/evidence/2026-12-30-firmwell-elf-dependencies/`。
