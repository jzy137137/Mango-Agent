# Runtime proc/sys 挂载点自动创建（Round 38）

日期：2026-12-29。

## 问题

`runtime_env.ensure_proc_mounts` 过去只挂载 **已经存在** 的 `proc`/`sys`
目录：

```python
if target.exists() and not os.path.ismount(target):
    ...
```

部分解包 rootfs（包括干净的 AC15 rootfs）不包含顶层 `proc`/`sys` 目录，
于是该函数静默跳过挂载。之后在 chroot/qemu 中运行服务时缺少 `/proc`，
`qemu-arm-static` 访问 `/proc/sys/vm/mmap_min_addr` 失败并直接退出，表现为
`httpd`/`cfmd` rc=1，看起来像 adapter/httpd 本身有问题，实际上是通用运行时
环境没有准备完整。

## 修复

`ensure_proc_mounts` 现在在挂载前自动创建缺失的 `rootfs/proc`、
`rootfs/sys`（`mkdir(parents=True, exist_ok=True)`），随后继续原有
`mount -t proc` / `mount --bind /sys` 逻辑；无法创建时跳过该目标，保持
失败安全。`release_proc_mounts` 不变。

新增单测 `test_ensure_proc_mounts_creates_missing_targets`：临时 rootfs 没有
proc/sys 目录，mock mount 能力与 `_run`，断言目录被创建且执行两次挂载命令。

## 影响范围

- 适用于所有尚未包含 proc/sys 挂载点的解包 rootfs；
- 不改变已存在 proc/sys 的固件行为；
- 不改变 profile-assisted/profile-less metadata。

## 限制

AC15 的干净 rootfs 即使创建了 proc/sys 并挂载，仍缺少 nvram shim/seed，
`/bin/cfmd` 未建立 `/var/cfm_socket`；这项修复是必要的基础环境准备，但不
等价于完成 Tenda cfmd/nvram 运行时干预。

## 验证

- 定向测试：`tests.test_runtime_env` 10 tests OK
- 全量测试：`Ran 766 tests / OK (skipped=4)`（设置 `MANGO_AC20_BINARY`；
  未设置时 skipped=5）
- 全量日志：`docs/evidence/2026-12-29-proc-mount-autocreate/full-test.log`
