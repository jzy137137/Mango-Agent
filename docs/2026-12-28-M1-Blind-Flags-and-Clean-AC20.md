# M1 盲测开关 + AC20 clean profile-less 结果

日期：2026-12-28。长期计划 M1。

## 已实现

- `discover_runtime_adapter(use_support_profile=..., use_runtime_profiles=...)`
- CLI / pipeline flags: `--no-support-profile --no-runtime-profiles --no-auto-hints`
- result.pipeline metadata: `profile_assisted`, `support_profile_used`, `runtime_profiles_used`, `auto_hints_used`
- AdapterExecutor qemu 选择：读 ELF endianness/machine 选 qemu；若 rootfs 没有正确 qemu，
  从 `/usr/bin/qemu-<arch>-static` 自动安装到 rootfs（修 AC20 mipsel 错用 qemu-mips）
- tests: `test_new_firmware_runner` 新增 profile-disable test；`test_adapter_qemu_arch` 3 tests；全量 657 pass / 4 skipped

## 盲测口径验证

- **v4 的 6 positive（AC20）是 profile-assisted**（support_profile ac20-httpd）→ 不算盲测
- `--no-support-profile --no-runtime-profiles --no-auto-hints` 的 warm-rootfs strictblind v1：
  metadata `profile_assisted=false`，但 rootfs 早已被 v4 修改 → **invalid**，不算盲测成功
- 为真正 clean：从 host D clean rootfs 重传到 VM `/home/vboxuser/ac20-rootfs-clean-20261228`，
  补齐 symlink（179 个）和 /dev 设备（D 盘提取不保留 symlink）
  - v1：缺 ld-uClibc.so.0（symlink 补之前）
  - v2：补 symlink 后 qemu-mips 选错 → Invalid ELF
  - v3：qemu 仍错误（rootfs 只有 qemu-mips，无 mipsel；copy_host 相对名解析到 /usr/bin/qemu-mips）
  - v4：**qemu 已正确**，attempt1 `wait_port 127.0.0.1:80` 超时 → 模型返回相同 adapter → duplicate_adapter 停止
- 结论：**M1 盲测开关生效**；clean AC20 profile-less 仍未 accepted/dynamic。
- 下一个 work item（M2）：从 staged 事实自己发现 AC20 host=192.168.0.1 / bootstrap main.html，
  不能靠 support_profile。

## Evidence

- docs/evidence/2026-12-28-ac20-strictblind-v1/（warm，invalid 盲测）
- docs/evidence/2026-12-28-ac20-strictblind-clean-v{1..4}/
- 全量测试：657 passed / 4 skipped
