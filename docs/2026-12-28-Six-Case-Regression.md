# 六 case 动态回归（2026-12-28）

VM: Ubuntu2204。命令：逐个 `python3 -m mango.dynamic.case_runner cases/<id>.json`（sudo）。
全部结果文件与日志：`docs/evidence/2026-12-28-six-case-regression/`。

| case | 已测 truth | 实测正例 | 漏报 | 耗时 | 结果 |
|---|---:|---:|---|---:|---|
| DIR-615 C2 3.03RUB21beta06 | 2 | 2 | — | 16.0s | 2/2 |
| DIR-816L 2.06.B01 | 6 | 5 | sub_40f700 | 84.2s | 5/6 |
| Edimax BR-6478AC V2 v1.23 | 6 | 6 | — | 553.1s | 6/6 |
| M32 A1 1.11B02 | 2 | 2 | — | 3.9s | 2/2 |
| M60 A1 1.12.B01 | 3 | 3 | — | 10.3s | 3/3 |
| R32 1.10B02 | 3 | 3 | — | 19.5s | 3/3 |

合计：**已测 truth 22，实测正例 21，已测口径召回率 21/22 = 95.5%**。
漏报：`sub_40f700`（同旧 baseline）。未测 truth：`get_ping_app_stat`、`sub_423160`（scenario-only，未计入口径）。
这与既有 baseline 的 21/22 = 95.5% 一致。

## 回归中遇到/解决的 runtime 状态坑

- 新 pipeline M32 accepted flow 曾 patch `/usr/bin/httpd`，case_runner 的 M32Harness detect_profile 因此报 `unreviewed SHA256`；
  先用 reviewed SHA `da9265...` 的 httpd 恢复；需要时再恢复整份 rootfs。
- 恢复干净 M32 rootfs 后第一次 0/2：**前一个 Edimax case 结束时留下的 httpd 还占着 80 端口**
  （`.mango_qemu` pid44596，Boa/Edimax 页面）。M32Harness 新 httpd 起不来，但 127.0.0.1:80 connect 成功，
  动态请求其实命中了 Edimax → 连续 no-crash。`fuser -k 80/tcp` 后重跑 M32 = 2/2、3.9s。
- 教训：case 之间要清 Port80/相关 qemu 进程，不能只靠每个 case 的 harness 善后。

## 验证

- 6 case 已逐个完成并留 case-result.json + 日志。
- 本次回归前全量测试 638 passed / 4 skipped（28cf6f8）。
