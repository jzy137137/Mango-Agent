# 新固件 AC20 blind 验证：未跑通（负结果）

日期：2026-12-28。目的：FirmCure 改动后，选一台之前没走过新闭环的现成固件，看是否同样能走到 dynamic verdict。

## 输入

- host rootfs：D:/chatgpt/ac20-reference/squashfs-root
- VM rootfs：/home/vboxuser/ac20-rootfs-test-20261104
- binary：/home/vboxuser/ac20-rootfs-test-20261104/bin/httpd
- reports：/home/vboxuser/ac20-auto-batch-v7/reports（11 个带 dynamic_queue）
- 用 `--no-auto-hints`，**hints=0**；auto acceptance http_status 200。

## 结果：runtime_repair_failed (duplicate_adapter)

- Stage1：facts_extracted，service_script `etc_ro/init.d/rcS`
- Composer：adapter_proposed
- repair:
  1. preflight_failed：`copy_file source does not exist: webroot_ro/nvram_default.cfg`
  2. preflight_failed：LLM 把 host 源写成 `/home/vboxuser/ac15-rootfs/lib/libnvram_shim.so`
     和 `/home/vboxuser/ab-parity/nvram-clean.bin`，被 host-source allowlist 拒绝
  3. start_httpd_service step_failed：`func:cfms_apmib_default, line:365, get mtd size is fail.`
  4. 模型给出相同 adapter → `duplicate_adapter` 提前停止（新增去重逻辑生效）
- 未进入到 dynamic，positive/recall 都没有。

## 这告诉我们什么

- 不能声称“新固件都能同样跑通”或“已经通用”。AC20 blind 是一个负结果。
- 在无 hints 时，LLM 会带入来自其他固件（ac15）的路径，说明通用性还需要：
  - 约束 adapter 不能引用 rootfs 外的绝对 host 路径（preflight 已在拦）
  - 从 staged 事实生成更可靠的 hints/启动计划，而不是旧经验硬编码
  - 对 AC20 这种 mtd size / cfmd 环境问题还要更多 runtime intervention
- 我们的 FirmCure 最小启动 plan 已进入 Composer/Repair prompt，但这次没救成 AC20；需要下一轮继续。

## Evidence

- docs/evidence/2026-12-28-ac20-blind-v1/（result.json, repair.json, staged.json 等）


## 后续：v4 成功

见 `docs/2026-12-28-AC20-Blind-Success.md`：接入 SHA-verified support_profile 后 AC20 blind 已 dynamic_done 11 records / 6 positive。
