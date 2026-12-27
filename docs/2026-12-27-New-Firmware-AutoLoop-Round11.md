# 新固件自动闭环 Round 11：修 PATH expansion 后 online repair 推进（仍未 accepted）

日期：2026-12-27（goal-d096d929）。

## 修复

- 发现 online AutoRepairLoop 4轮卡在 `FileNotFoundError: 'chroot'`，因为 composer 生成
  的 adapter `start_process.env.PATH = "$PATH:/etc/ath"` 是字面量。
- 在 AdapterExecutor 增加 `_expand_process_env`：`$VAR` / `${VAR}` 按宿主 env 展开，
  `start_process` 和 `chroot_exec` 都使用；新增 tests/test_adapter_env.py（2 tests）。
- 结果：chroot 错误消失，AutoRepairLoop 能继续迭代。

## r11（从上轮 DeepSeek 最终 adapter 继续）

- max_calls=6, max_total_tokens=24000，实际 calls 3，status budget_exhausted，rounds4
- 4 轮结果：
  1. `Start HTTP Service via rcS` → start_process rc1（无输出）
  2. `Wait for HTTP Service` → port 80 timeout
  3. `Start HTTP Service Directly` → `sbin/httpd` qemu SIGSEGV(-11)
  4. 同 3 → 同 SIGSEGV
- 最终 adapter 是 EnsureDummyInterface(dummy0,192.168.1.1/24) + start_process sbin/httpd + wait80 + check /www/login.asp
- 仍未 accepted；下一步更多 repair budget / 给提示（httpd 需 -h /www -p80、br0 192.168.0.1、正确 cwd等）。

## 证据

- docs/evidence/2026-12-27-new-firmware-dir825-online-repair-r11
