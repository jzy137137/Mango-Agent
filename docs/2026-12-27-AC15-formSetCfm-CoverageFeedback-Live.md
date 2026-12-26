# 真实固件 AC15 formSetCfm：coverage feedback 新 guard-field mutation 实际闭环

日期：2026-12-27。

## 选择

- 真固件：Tenda AC15 `httpd`，armel，`rootfs=/home/vboxuser/ac15-rootfs`
- truth：AC15 truth35 的 CVE 函数 `formSetCfm`
- 报告：`C0179-a0`，正确 endpoint `/goform/setcfm`（之前 endpoint-discovery 已确认）
- 从原报告复制干净目录 `/home/vboxuser/ac15-c0179-oracle-test`，删除旧的
  `guard-probe.json` / `coverage-feedback.json`，避免跳过已 positive 的 chain

## 实际运行

- 新 `dynamic_coverage_feedback.run_for_folder`：
  - seed 2048B
  - 读 `report.json`，由 `guard_fields.field_candidates()` 得到
    `funcname=save_list_data` 等字段组合
  - 自动生成带 guard 字段的请求并 collect coverage
- 结果：两条 chain（3、4）都是 `status=crash`
  - pcs=1872, new_pcs=41
  - `positive_chains = [{"chain_index": 3, "function": "formSetCfm"},
    {"chain_index": 4, "function": "formSetCfm"}]`
- 未改 `dynamic.json` 原 `dynamic_no_crash` verdict

## 过程中发现的两个真实环境问题

1. 端口 80 被一个陈旧 `/qemu-mips-static /sbin/httpd` 占用，导致 AC15 qemu 新实例
   `bind` 失败，coverage 只看到 40 PCs / 4095 bytes；清掉该陈旧进程后 80 释放。
2. AC15 `httpd` 依赖 `cfmd`；缺 cfmd 时 stderr 报 `connect cfmd failed!`。
   需要先起 br0 192.168.0.1/24 + `chroot ... /bin/cfmd`
   （`QEMU_SET_ENV=LD_PRELOAD=/lib/libnvram_shim.so`）并等 `/var/cfm_socket`。
   起 cfmd 后 coverage 才拿到 1872 PCs 并 crash。

## 证据

`docs/evidence/2026-12-27-ac15-formsetcfm-coverage-feedback/coverage-feedback.json`
