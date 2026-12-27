# Edimax BR-6478AC V2 v1.23 自动闭环与旧 positive 基线对照

日期：2026-12-27。首次其他固件 truth 对照（长期目标 Round 1）。

## 输入

- rootfs: /home/vboxuser/cross-fw/edimax/rootfs
- binary: bin/webs (mipsel, sha256 8dccd523...)
- 32 个有 dynamic_queue 的 report-only（旧 full dynamic 32 个函数）
- profile: edimax-br6478acv2-httpd
  - host 127.0.0.1, port 80, auth admin:1234, timeout 4, max_payloads 6
  - sink bof/ci/fmt，无 cfmd/nvram shim
- 旧 positive 基线：`data/truth-edimax.json`
  - old dynamic: 2 个 dynamic_confirmed + 5 条 dynamic_crash
  - `stainfo` 同时 confirmed/crash，函数去重后 **6 个唯一 positive / 32 tested**

## 自动结果

运行 `auto_batch --rootfs ... --binary .../bin/webs --truth data/truth-edimax.json --auto-endpoint --resume`

- records 32: **positive 6, no_positive 26, errors 0**
- truth_tested 6, truth_positive_functions 6 → **recall_on_tested_truth = 1.0**
- 旧 positive 逐函数全部找回：
  formAccept (confirmed), formL2TPSetup (crash), formPPTPSetup (crash),
  formStaDrvSetup (crash), mp (crash), stainfo (confirmed+crash)
- missing: []
- tool_only: []
- elapsed: 361.6s（另 formAccept smoke 5.0s）
- 结果 verdict 类型与旧基线逐项一致
- precision: 没有完整负例 truth，不声称；额外命中单独报告为 []

## 正确率对照（与旧实验基线）

| 指标 | 旧实验 | 工具 |
|---|---:|---:|
| queued reports | 32 | 32 |
| positive 唯一函数 | 6 | 6 |
| 其中 confirmed 函数 | 2 | 2 |
| positive 占 queued | 18.75% | 18.75% |
| 旧 positive 召回 | — | 6/6 = 100% |
| 漏报 | — | 0 |
| 工具额外命中 | — | 0 |
| errors | — | 0 |

## 结论

Edimax 是第一个独立于 AC15/AC20/AC18 的 auto-loop truth 对照：旧 6 个
dynamic positive 全部自动复现，没有漏报、没有额外命中、0 error。这支持工具泛化，
但 recall 的 6/6 是“取回旧 positive”口径，不是整个固件的全局穷尽率。
