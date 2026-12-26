# AC15 formSetCfm：service-profile 驱动的全自动闭环

日期：2026-12-27。

## 最简命令

目录只有 `report.json`，rootfs `/home/vboxuser/ac15-rootfs`；不再传 arch/host/port/bootstrap/
timeout/one-shot/max-payloads/binary/dfilter/only：

```bash
python3 -m mango.dynamic.auto_loop /home/vboxuser/ac15-c0179-autoloop-profile \
  --rootfs /home/vboxuser/ac15-rootfs --run-dynamic
```

## 自动推导

- `support_profiles.match_profile(rootfs)` 按 ELF sha256 匹配 `ac15-httpd` profile：
  - arch=armel, host=192.168.0.1, port=80, bootstrap=/main.html, binary=bin/httpd
  - dynamic_defaults: dfilter=0x8000..0xefce0, timeout=4.0, one_shot=true, max_payloads=6
- auto_loop 合并 profile 默认值后自动起 cfmd、跑 dynamic、跑 coverage feedback
- `start_cfmd` 在 socket 出现后再 settle 1.5s，避免初始 dynamic 抢跑出现
  `dynamic_unverified` / no-listener

## 结果

- `[runtime-env] cfmd ready pid=33119`
- bootstrap /main.html: cookie=yes
- initial dynamic: dynamic_no_crash ×2（5 lengths ×2 chains）
- coverage feedback:
  - chain 3 status=crash, pcs=1872 new=41
  - chain 4 status=crash, pcs=1872 new=41
- final status=positive
- 证据目录 `docs/evidence/2026-12-27-ac15-autoloop-profile/`
