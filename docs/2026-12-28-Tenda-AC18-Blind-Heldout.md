# Tenda AC18 blind heldout 验证（DeepSeek pipeline）

日期：2026-12-28。性质：**blind（未给 auto hints）的现成固件验证**，不是 6-case regression 的一员，也没有提供 truth。

## 输入

- rootfs：`/home/vboxuser/cross-fw/tenda-ac18-blind/rootfs`
- 静态 reports：`/home/vboxuser/cross-fw/tenda-ac18` 中 2 个带 dynamic_queue 目录
  - `cve-2026-154140-56a74-v2` → `formGetPortStatus`
  - `v5-formQuickIndex` → `formQuickIndex`
- `--no-auto-hints`：**hints = 0**，没有从旧 accepted adapter 借提示
- 未提供 service profile / recipe / truth
- acceptance 是自动生成：composer adapter 有 http_request → `http_status 200`

## 结果

- StagedDiscoveryAgent：`facts_extracted`，service_script `etc/init.d/rcS`
- AdapterComposer：`adapter_proposed`，4 actions
- AutoRepairLoop（DeepSeek）：attempt1 preflight_failed → **attempt2 accepted**
  - rounds=2，1 call，7,932 tokens
- dynamic_done：**2 records / 0 positive / 246.0s**
  - `cve-2026-154140-56a74-v2` / `formGetPortStatus`：no_positive，**dynamic_unverified=1**
  - `v5-formQuickIndex` / `formQuickIndex`：no_positive，**dynamic_unverified=1**
- 没有 truth → 只报 discovery verdict，**不计算 recall / precision**。
- 解释：blind heldout 的自动闭环确实跑到了 dynamic verdict，但这次没有动态确认；
  dynamic_unverified 不等于 no-crash，也不能据此声称“不存在漏洞”。

## 这次发现并修掉的 bug

1. Tenda report 带旧 measurement 的 `one_shot` 字段；auto_loop 继承该值并与
   `external_service=True` 组合 → `ValueError: external_service cannot be combined with one_shot`。
   修复：new_firmware_runner 的三处 dynamic_kwargs 显式 `one_shot=False`。
2. `/tmp/mango-new-firmware-dynamic.json` 之前由 root 创建；下一次 vboxuser 的 `rm -f` 失败，
   remote 命令又异常，结果读到了旧 M32 JSON 并误报 dynamic_done。
   修复：`_remote_dynamic` 用 sudo 删除旧结果，并解析脚本 `RC=`，非 0 直接
   `dynamic_remote_failed` 带 log tail；绝不读旧文件。
3. host 端 Tenda blind rootfs 副本用 VM tar --dereference 生成（Windows 无法创 Linux symlink）；
   `etc/home/root` 是 /var/* 的绝对 symlink，用 host var/* 内容补齐给 discovery 读；
   AdapterExecutor 仍使用 VM 原始 rootfs。

## 证据

- docs/evidence/2026-12-28-tenda-ac18-blind-heldout/（8 个文件，含 result.json/hints.json/repaired 记录）
- 测试：640 passed / 4 skipped
