# Firmwell：RPATH/RUNPATH 解析与 runtime probe 主动依赖重放

日期：2026-12-30。Round 38 已实现 ELF `PT_INTERP`/`DT_NEEDED` 闭包审计和
rootfs 内部 symlink replay，但审计只检查标准库目录与 rootfs basename 索引，
没有读取 `DT_RPATH`/`DT_RUNPATH`；runtime probe 也只在 repair loop 的
`missing_loader` blocker 之后才生成依赖步骤。Round 39 补上这两点。

## 1. 实现

### 1.1 `elf_dependencies`

- 解析 `DT_RPATH`（tag 15）与 `DT_RUNPATH`（tag 29），按冒号拆成搜索目录；
- 支持 `$ORIGIN` / `${ORIGIN}` 展开为当前 ELF 所在 rootfs 目录，并规范化
  相对目录；
- `audit_rootfs` 查找 `DT_NEEDED` 时先检查这些动态搜索目录，再检查通用
  库目录（`/lib`、`/usr/lib`、多架构目录等）；
- `inspected` 记录增加 `rpath`/`runpath`；`missing` 记录增加
  `search_dirs`，便于审计；
- 新增 `audit_replay_steps(audit)`：把审计中“标准搜索路径缺失、但 rootfs
  有 alternative”的条目转换为 symlink 步骤。

说明：这里按“动态搜索目录 ∪ 通用目录”的简化模型审计，不实现 loader 的
完整 `DT_RPATH`/`DT_RUNPATH` 优先级、`LD_LIBRARY_PATH`、`ld.so.cache` 与
secure-execution 语义。

### 1.2 `runtime_probe_agent`

- 在 daemon/server `start_process` 之前，对目标 server binary 和 daemon
  binaries 做 ELF 依赖闭包审计；
- 若发现 rootfs 内可重定位库，主动把 `symlink` 步骤加入 profile 的
  `probe_steps`，而不是等到 adapter 失败后由 blocker 驱动；
- evidence 增加：

```text
ELF dependency audit: <nodes> nodes, <missing> missing,
<replay> internal symlink replay steps
[; unresolved: ...]
```

- 已有的 symlink 步骤按 link 去重；无 ELF target 时保持安静。

## 2. 真实验证

### 2.1 真实 rootfs 复跑审计

```text
M32 /usr/bin/httpd:
  inspected = 13 ELF nodes, missing = 0, unresolved = 0
  rpath/runpath = （目标/库中未出现）

DIR-615 /sbin/httpd:
  inspected = 10 ELF nodes, missing = 0, unresolved = 0
  rpath/runpath = （目标/库中未出现）
```

这说明真实二进制当前没有 RPATH/RUNPATH 条目；RPATH/RUNPATH/`$ORIGIN`
行为由合成 ELF 单测覆盖。

### 2.2 真实 runtime probe 主动 replay

在临时复制的 DIR-615 rootfs 中把 `/lib/libnvram.so` 移到
`/opt/lib/libnvram.so`，直接运行：

```text
python3 -B -m mango.dynamic.runtime_probe_agent --rootfs <copy>
```

结果：

```text
status = profile_proposed
profile_steps = 5
symlinks = [
  ("/lib/libnvram.so", "/opt/lib/libnvram.so")
]
evidence = ELF dependency audit: 10 nodes, 1 missing,
           1 internal symlink replay steps
starts = ["/sbin/httpd"]
```

即 runtime probe 在**尚未发生运行失败**时就主动生成了内部依赖 symlink 步骤。
这与 Round 38 的受控 qemu 重放互补：Round 38 证明了 symlink 能恢复真实
loader，本轮证明了 probe 会在计划阶段生成该步骤。

## 3. 测试

新增 3 个测试，测试基线 905 → **908**：

- `test_inspect_elf_reads_rpath_and_runpath`：解析 `DT_RPATH` /
  `DT_RUNPATH` 的路径列表；
- `test_audit_uses_runpath_and_origin_for_dependency_lookup`：
  `$ORIGIN/private` 展开后能找到依赖，正常加入闭包；
- `test_probe_proposes_symlink_for_relocated_elf_dependency`：
  runtime probe 主动生成两个 symlink 并输出审计 evidence。

- Windows 全量：`Ran 908 tests / OK (skipped=8)`；
- VM 全量：`Ran 908 tests / OK (skipped=2)`；
  - `docs/evidence/2026-12-30-ten-hour-sprint/windows-full-tests-round39.log`
  - `docs/evidence/2026-12-30-ten-hour-sprint/vm-full-tests-round39.log`

## 4. 口径与限制

- 不是完整 dynamic linker 模拟：没有 `LD_LIBRARY_PATH`、`ld.so.cache`、
  `LD_PRELOAD`、`dlopen` 插件、符号版本/ABI 校验；
- RPATH/RUNPATH 仅按搜索目录集合处理，未实现全部优先级差异；
- 真实 runtime probe 只验证了“生成 profile 步骤”；本轮没有把该 profile
  再组成 adapter 并跑完整 HTTP acceptance；
- 仍然不复制 host/不同架构库；rootfs 确实缺失库时只记录 unresolved；
- 受控移库不是固件天然缺陷，也不是服务验收或漏洞结论。

## 5. 证据

- `docs/evidence/2026-12-30-firmwell-rpath-probe/audit-m32-rpath.json`
- `docs/evidence/2026-12-30-firmwell-rpath-probe/audit-dir615-rpath.json`
- `docs/evidence/2026-12-30-firmwell-rpath-probe/probe-dir615-relocated.json`
- `docs/evidence/2026-12-30-firmwell-rpath-probe/probe-dir615-relocated.log`
