# 6 case 回归：service identity gate 后的当前代码（Round 12）

日期：2026-12-29。使用当前代码（包含请求级 service identity gate，但 gate/record
默认关闭）重跑 6 个 `case_runner`。

## 结果

| case | 实测 / tested truth | 漏报 | 耗时 |
|---|---:|---|---:|
| D-Link DIR-615 C2 | 2/2 | — | 23.1s |
| D-Link R32 1.10B02 | 3/3 | — | 23.1s |
| D-Link M60 A1 1.12.B01 | 3/3 | — | 18.0s |
| D-Link DIR-816L 2.06.B01 | 5/6 | `sub_40f700` | 175.2s |
| Edimax BR-6478AC V2 | 6/6 | — | 804.8s |
| D-Link M32 A1 1.11B02 | 2/2 | — | 5.5s |

合计 **21/22 = 95.5%**；6 个 `case_runner` 全部 `rc=0`。与上次基线一致：

- DIR-816L 仍只漏 `sub_40f700`；
- Edimax 仍为 6/6；
- 没有新增 truth 漏报。

本次 Edimax 单 case 耗时 804.8s（上次记录 529.5s），但 `rc=0`、结果仍为
6/6；耗时差异没有改变计分结论。

## 口径：这不是 strict benchmark

这是 `case_runner` / `auto_batch` 的 6 case 路径，不是 profile-less 严格评测。
本次实际记录：

| case | adapter | dynamic profiles |
|---|---|---|
| DIR-615 C2 | `auto_batch` | `dlink-dir615c2-303` |
| DIR-816L | `dir816l_rcs` | `dlink-dir816l-2.06-httpd` |
| Edimax | `auto_batch` | `edimax-br6478acv2-httpd` |
| M32 | `m32_like` | 无 |
| M60 | `m60_harness` | 无 |
| R32 | `m32_like` | 无 |

因此本轮维持的是历史 6 case 基线 21/22，不能把这 21/22 写成新的 strict
profile-less 结果。DIR-615、DIR-816L、Edimax 的 `case_runner` 记录中仍有
support profile。

## 前置检查与清理

运行前确认：

- M32 `usr/bin/httpd` SHA256：
  `da9265da6dcc9f50b76d0a6d9ba578f260427c3f162cbd1abadf354a8a467bd8`
  （审核过的干净 SHA）；
- DIR-615 `sbin/httpd` SHA256：
  `2bc18062ab4555d2523c66f32237eed302655a6ebb7273051bf992e3065ec519`；
- VM 磁盘约 1.6G 可用；
- 6 个 case 串行运行，每个 case 使用独立工作目录。

## 证据

- `docs/evidence/2026-12-29-six-case-regression-round12/summary.json`
- `docs/evidence/2026-12-29-six-case-regression-round12/run.log`
- `docs/evidence/2026-12-29-six-case-regression-round12/rc.txt`
- `docs/evidence/2026-12-29-six-case-regression-round12/logs/`
- `docs/evidence/2026-12-29-six-case-regression-round12/*/case-result.json`
- 本地工作区另有 `six-case-round12.tar.gz`（完整工作目录，含每个 case 的
  reports/dynamic.json）；它被 `.gitignore` 的 `*.tar.gz` 规则忽略，不随仓库
  提交。

全量测试仍是 `Ran 853 tests / OK (skipped=6)`（Windows，设置
`MANGO_AC20_BINARY`）；VM 定向 `156 tests / OK`。6 case 本轮没有改代码，
只重跑当前代码并记录结果。
