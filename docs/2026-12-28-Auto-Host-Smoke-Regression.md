# 自动 host 推导后的 smoke 回归（2026-12-28）

Tenda v4 首次验证：`--host` 省略 -> 自动 `effective dynamic host: 192.168.0.1`，2 records / 0 positive / dynamic_no_crash=1 each。
为确认 auto-host 不破坏之前成功路径，重跑 M32 与 DIR825：

- **M32 v8**：不传 host、不传 acceptance/hints 文件
  - auto hints 10 from `...new-firmware-pipeline-m32-v7/accepted-adapter.json`
  - auto acceptance http_status 200
  - attempt1 preflight_failed → attempt2 accepted
  - `effective dynamic host: 192.168.123.254`
  - dynamic_done：2 records / 1 positive
- **DIR825 v2**：不传 host、不传 acceptance/hints 文件
  - auto hints 6 from `...online-repair-r12/accepted-adapter.json`
  - auto acceptance http_status 200
  - attempt1 preflight_failed → attempt2 accepted
  - `effective dynamic host: 127.0.0.1`
  - dynamic_done：4 records / 0 positive

结论：auto-host 来自 accepted adapter 的 wait_port/http_request/dummy CIDR，在 3 台固件上分别得到
192.168.0.1 / 192.168.123.254 / 127.0.0.1，且 M32/DIR825 原结果不回退。
证据：docs/evidence/2026-12-28-new-firmware-pipeline-m32-v8/、...dir825-v2/、...tenda-ac18-blind-v4/。
