# Round 40 最终代码回归：6 case 与 AC15 cached replay

本文件记录 Round 40 LLM/repair 通用改动后的最终代码复验。复验不改 verdict、
不补 truth、不放宽 strict/runtime-assisted 口径。

## 1. 6 case

两次完整串行运行（均无 per-case 重试，保留全部结果）：

| 运行 | 结果 | 说明 |
| --- | --- | --- |
| 第一次完整运行 | **20/22** | M60 `sub_9af70` 为 no-crash；其余五个 case 与 Round 39 相同 |
| 第二次完整运行 | **21/22** | M60 恢复 3/3；仅 DIR-816L 漏 `sub_40f700` |
| M60 单 case 连续重复 | 3/3、3/3、3/3 | 全部复现 `sub_9af70` |

第二次完整运行逐 case：

- DIR-615 C2：2/2，27.1s；
- R32：3/3，25.3s；
- M60：3/3，26.1s；
- DIR-816L：5/6，223.8s，漏 `sub_40f700`；
- Edimax：6/6，720.2s；
- M32：2/2，8.2s；
- 总 21/22，sum(case elapsed)=1030.7s。

M60 `sub_9af70` 的波动发生在未修改的 `m60_harness`：

- Round 39：`brute_hmac_prefix` 在 prefix=6、HTTP 401 时服务器崩溃，记
  `dynamic_crash`；
- Round 40 第一次完整运行：prefix 枚举到 E，返回 HTTP 200，服务未崩溃，
  记 no-crash；
- Round 40 三次重复与第二次完整运行均复现 3/3。

Round 40 没有修改 `m60_scenarios.py` / `m60_dhmapi.py` / M60 harness；
因此这是输入/运行时波动，不把它隐藏为“稳定 21/22”。最终以第二次完整
运行达到 21/22，同时保留第一次 20/22 与全部重复实验。

证据：

- `docs/evidence/2026-12-30-six-case-round40/run1-full-summary.json`
- `docs/evidence/2026-12-30-six-case-round40/run2/summary.json`
- `docs/evidence/2026-12-30-six-case-round40/m60-flakiness.json`
- `docs/evidence/2026-12-30-six-case-round40/logs/`
- `docs/evidence/2026-12-30-six-case-round40/run2/logs/`
- `docs/evidence/2026-12-30-six-case-round40/m60-repeat1..3/`

## 2. AC15 cached discovery/repair pipeline

Round 40 最终代码上重跑 cached replay（不调用网络模型）：

- `stage=dynamic_done`、`validation.ok=true`；
- 32 records / 12 positive；
- verdicts：`dynamic_crash=18`、`dynamic_unverified=2`、
  `dynamic_no_crash=34`、`dynamic_confirmed=0`；
- service restarts 21（report 14、chain 7），均为 executed；
- elapsed 1623.7s；`network_llm_calls=0`、`replayed_chat_calls=1`；
- `runtime_assisted=true`，使用 AC15 shim `/lib/libnvram_shim.so`、
  `/dev/nvram` 与 `LD_PRELOAD`；support profile/runtime profile/auto hints
  均未使用；不是 strict、不是 fresh LLM。

两个 unverified：

- `C0054-a0` / `formSetSambaConf`
- `C0061-a0` / `formSetFirewallCfg`

两条记录的 `dynamic` 结果均为 `no-listener`，在需要共享服务 session 的
pre-request 序列前没有 session，触发请求没有执行；不是漏洞结论。旧 cached
基线使用另一份 workspace/ reports，曾记录 0 unverified、19 restarts、
238 identity rows。本轮重建工作区时使用了 `ac15-auto-batch-full/reports`：

- 该批次 32 reports 中，C0054/C0061 的 `report.json` 带旧的 embedded
  `dynamic` 字段，hash 与 `ac15-auto-batch-work` /
  `truth35-dynamic-20261219` 的对应文件不同；
- 本轮 rows=228，而旧基线 rows=238；
- 因此 **不能把本轮的 2 unverified 直接归因为 Round 40 代码回归，也不能
  声称已用完全相同输入复现 0 unverified**；
- 为分辨输入批次影响，曾尝试改用 `ac15-auto-batch-work/reports` 重跑，
  但该附加重跑被取消，未产生可引用结果。

结论：AC15 cached replay 在重建输入上仍得到 32 records / 12 positive 和
`dynamic_done`，但最终代码的 **0 unverified / 19 restarts 生命周期基线尚未
以同一输入复现闭合**；需要保留原 reports fixture 后重跑才能做严格同输入
归因。Round 40 没有修改 `dynamic_runner.py` 的 dynamic 生命周期路径。

证据：

- `docs/evidence/2026-12-30-ac15-cached-discovery-pipeline-round40/summary.json`
- `docs/evidence/2026-12-30-ac15-cached-discovery-pipeline-round40/out/result-replay.json`
- `docs/evidence/2026-12-30-ac15-cached-discovery-pipeline-round40/out/C0054-a0-dynamic.json`
- `docs/evidence/2026-12-30-ac15-cached-discovery-pipeline-round40/out/C0061-a0-dynamic.json`
- `docs/evidence/2026-12-30-ac15-cached-discovery-pipeline-round40/run.log`

## 3. 测试

- Windows：`Ran 918 tests / OK (skipped=9)`；
- VM：`Ran 918 tests / OK (skipped=3)`；
- 日志：`docs/evidence/2026-12-30-ten-hour-sprint/windows-full-tests-round40.log`、
  `docs/evidence/2026-12-30-ten-hour-sprint/vm-full-tests-round40.log`。
