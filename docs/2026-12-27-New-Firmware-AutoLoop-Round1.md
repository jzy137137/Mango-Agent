# 新固件自动闭环 Round 1：accepted adapter → auto_loop(auto_endpoint) → dynamic verdict

日期：2026-12-27。目标 goal-d096d929（Round 1）。

## 目标

把仓库已有但分散的自动组件接成“新固件自动闭环”，不再只做预置 case 回放。

## 本轮接上的第一段（真实 firwmare）

- 固件：D-Link DIR-825 Rev.B 2.10WWB01（MIPS，heldout 目标）
- 无预置：`cases/` 无它，`service-profiles` 无它，`trigger-recipes` 无它，`truth` 无它
- rootfs：`/home/vboxuser/cross-fw/dir825-heldout/rootfs`
- 静态报告：`runs/dlink-dir825-20261224/post-fix-full/` 中 4 个 dynamic_queue 函数
  - sub_413868, sub_413C60, sub_414134, set_basic_api
- 运行 adapter：`docs/evidence/2026-12-26-dir825-heldout/zero_hint_accepted_adapter.json`
  （之前由 StagedDiscoveryAgent/AdapterComposer/AutoRepairLoop/RuntimeProbeAgent 的
  zero-hint 自动修复流程产出的 accepted adapter）
- 新入口：`mango.dynamic.new_firmware_runner`
  - AdapterExecutor 运行 accepted adapter，真实启动 DIR825 httpd
  - 4 个 queued report 逐个 `auto_loop.run_for_folder(auto_endpoint=True)`，无 profile/recipe
  - 最后清理服务

## Round 1 结果

- 入口 stage：**dynamic_done**，adapter_status：**accepted**
- records 4，positive 0，elapsed 51.8s
- 4 个函数都是 dynamic_no_crash（每函数 2 链）
- auto_endpoint 尝试 `set_basic_api` 的 `/goform/set_basic_api` → handler=False
- 没有 truth，不计算 recall；这是 discovery verdict，不是正确率

## 现在接上了什么 / 还没接什么

已接：**accepted runtime adapter 启动 → 实际 HTTP 服务 → auto_loop/auto_endpoint → dynamic verdict**

还没接（Round 2+）：
1. 从 `StagedDiscoveryAgent` → `AdapterComposer` → `AutoRepairLoop/RuntimeProbeAgent`
   现场自动生成这个 accepted adapter（当前仍读已有 accepted 文件）
2. 自动静态候选/endpoint/trigger 生成（本例使用已有静态 report；auto_endpoint 只覆盖了 1 个）
3. 在“无 report、无 adapter”的固件上从 rootfs 全自动走到 verdict

## 证据

- docs/evidence/2026-12-27-new-firmware-dir825/result.json
- docs/evidence/2026-12-27-new-firmware-dir825/run.log
- 代码：mango/dynamic/new_firmware_runner.py
