# Firmwell 依赖感知重放：ELF interpreter/DT_NEEDED 审计与内部 symlink 修复

日期：2026-12-30。此前 Firmwell init probe 能把动态加载器错误分类为
`missing_loader` / `missing_library`，但没有依赖感知的修复步骤：只能继续
交回 LLM 或人工。本轮增加 rootfs 内 ELF 依赖闭包审计，并在库存在于 rootfs
其他位置时生成确定性的 symlink replay 步骤。

## 1. 实现

### 1.1 `mango/dynamic/elf_dependencies.py`

纯 Python（不依赖 readelf/ldd）解析 ELF：

- 支持 32/64-bit、little/big-endian；
- 读取 `PT_INTERP` 和 `PT_DYNAMIC`，解析 `DT_NEEDED`；
- `audit_rootfs(rootfs, targets)` 从目标二进制开始，沿 interpreter 和
  `DT_NEEDED` 递归遍历，构建 rootfs 内的依赖闭包；
- 先检查标准库目录（`/lib`、`/usr/lib`、多架构目录等），找不到时再按
  basename 在 rootfs 内索引；
- 每个 missing 记录保留 `kind`、`name`、`expected`、`alternatives` 和
  `needed_by`，能明确区分“rootfs 内存在但不在 loader 默认搜索路径”与
  “rootfs 内确实不存在”；
- 所有路径解析走 rootfs-aware `resolve_in_rootfs`，不会跟随出 rootfs。

`missing_dependency_steps(rootfs, paths)`：

- 如果目标路径已存在则不生成步骤；
- 只在同一 rootfs 内找到同名库候选时生成 `symlink` 步骤；
- 不复制 host 库，不跨架构复制，不伪造缺失库。

### 1.2 Init blocker 接入

`init_runtime_blockers.deterministic_init_steps` 增加可选 `rootfs`：

- `missing_loader` blocker，以及名称含 `.so` 的 `missing_path` blocker，
  会调用 `missing_dependency_steps`；
- 已有 adapter 中已经存在的 symlink link 会被跳过；
- 原有 `/dev/mtd*`、`/dev/mf_*` 的保守占位步骤保持不变。

`repair_loop` 在 init probe 后调用：

```text
deterministic_init_steps(blockers, adapter, rootfs=self.rootfs, limit=4)
```

一次 deterministic init intervention 最多应用 4 个已解析步骤；仍由
`_init_intervention_applied` 保持每次 repair loop 至多一次自动 init 干预。

## 2. 真实验证

### 2.1 真实 rootfs 依赖审计

在 VM 上对已有真实固件 rootfs 运行依赖闭包审计：

```text
M32 /usr/bin/httpd:
  inspected ELF nodes = 13
  missing dependencies = 0
  unresolved targets = 0
  target interpreter = /lib/ld-linux-aarch64.so.1
  target arch = aarch64

DIR-615 /sbin/httpd:
  inspected ELF nodes = 10
  missing dependencies = 0
  unresolved targets = 0
  target interpreter = /lib/ld-uClibc.so.0
  target arch = mips
```

这说明这两份真实固件的直接/传递用户态依赖闭包在 rootfs 内完整；没有发现
真实缺失库。结果不是固件安全结论。

### 2.2 受控真实 loader 重放

把 DIR-615 rootfs 复制到临时目录，并把 `/lib/libnvram.so` 移到 loader
默认搜索路径之外的 `/opt/lib/libnvram.so`：

```text
audit missing:
  name = libnvram.so
  expected = /lib/libnvram.so
  alternatives = [/opt/lib/libnvram.so]

generated step:
  symlink /lib/libnvram.so -> /opt/lib/libnvram.so
```

真实 qemu-mips + 真实 `/sbin/httpd`：

```text
应用 symlink 前:
  rc = 16
  output = "/sbin/httpd: can't load library 'libnvram.so'"

应用 symlink 后:
  rc = 124（运行到 3 秒 timeout）
  loader error = 消失
```

这证明内部 symlink replay 能让真实 qemu loader 重新解析目标库并进入程序
执行；`rc=124` 只表示进程运行到 timeout，不代表 HTTP 服务已验收或漏洞结果。
该实验是受控的库位置变更，不是发现该固件天然缺库。

## 3. 测试

新增 5 个测试，测试基线 900 → **905**：

- `tests/test_elf_dependencies.py` 4 个：
  - 32/64-bit、little/big-endian ELF 的 interpreter/NEEDED 解析；
  - 非 ELF fail-closed；
  - 审计发现 relocated libraries 并生成 symlink 步骤；
  - 已存在路径不覆盖。
- `tests/test_init_runtime_blockers.py` 1 个：
  - `missing_loader` blocker 在同 rootfs 找到副本时生成 symlink，已有
    adapter symlink 不重复。

- Windows 全量：`Ran 905 tests / OK (skipped=8)`；
- VM 全量：`Ran 905 tests / OK (skipped=2)`；
  - `docs/evidence/2026-12-30-ten-hour-sprint/windows-full-tests-round38.log`
  - `docs/evidence/2026-12-30-ten-hour-sprint/vm-full-tests-round38.log`

## 4. 口径与限制

- 依赖审计解析 `PT_INTERP` + `DT_NEEDED` 闭包，不解析 `RPATH/RUNPATH`、
  `ld.so.cache`、`LD_PRELOAD`、`dlopen` 插件或脚本语言库；
- 只在同一 rootfs 内找到同名库时自动 symlink；rootfs 真缺库时不会从 host
  复制不同架构库，也不会伪造库；
- 真实 qemu 重放证明了 loader 恢复，不是服务 acceptance、HTTP 200 或漏洞
  结论；
- `repair_loop` 的 blocker→步骤集成有单测，但尚未用真实 LLM repair loop
  走完一个“天然缺库”的端到端案例；
- 仍是 runtime-assisted/qemu-user 路线，不解决 PID1、内核驱动、netlink、
  VLAN 等 tier B 依赖。

## 5. 证据

- `docs/evidence/2026-12-30-firmwell-elf-dependencies/audit-m32.json`
- `docs/evidence/2026-12-30-firmwell-elf-dependencies/audit-dir615.json`
- `docs/evidence/2026-12-30-firmwell-elf-dependencies/replay-steps.json`
- `docs/evidence/2026-12-30-firmwell-elf-dependencies/replay-summary.json`
- `docs/evidence/2026-12-30-firmwell-elf-dependencies/qemu-before.out`
- `docs/evidence/2026-12-30-firmwell-elf-dependencies/qemu-after.out`
- `docs/evidence/2026-12-30-firmwell-elf-dependencies/run_dependency_replay.sh`
