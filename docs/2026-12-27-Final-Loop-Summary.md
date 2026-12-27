# Mango 真实固件自动闭环：最终回归总结

日期：2026-12-27。

## 最终结果（超过/达到旧人工基线）

| 固件 | truth_tested | positive | recall | 旧/目标 |
|---|---:|---:|---:|---:|
| AC15 truth35 | 32 | 20 | 62.5% | 旧 17/30=56.7% |
| AC20 truth19 | 11 | 9 | 81.8% | 至少 9/11 |
| AC18 truth35 | 32 | 22 | 68.75% | 至少 22/32 |

- 全量单测：615 passed / 4 skipped
- AC15 可测 truth32中 20 positive；AC20 有 queue11中 9；AC18 有 report 的32中22
- AC15 的 7个lost positives已通过恢复正确 endpoint report 全部找回；
  之后 remaining14 auto_endpoint 又新增 formWriteFacMac / formSetPPTPServer → 20/32

## 已打通的闭环与方法

1. runtime 自检/自修复
   - BR0/host、proc/sys、stale qemu-httpd 清理
   - cfmd + nvram shim，按 preload gate 启动；profile驱动 AC15/AC20/AC18
   - no-listener / env_broken 自动清端口+重试一次，记录 env_retries
2. endpoint
   - auto_endpoint：report endpoint_for 为空时 from page endpoint_pool -> gdb handler probe -> apply
   - 完整 pool + candidate_paths + stop_on_first
3. dynamic / mutation
   - request oracle：invalid_input / not_reached / handler_no_sink / sink_no_crash 区分
   - function-level source/sink fallback、gdb reachability、--reachability oracle
   - sink_categories bof/fmt/ci，guard_fields (sub_2BA8C + websGetVar)、schema typed variants
   - coverage feedback length doubling、input_dependency differential-coverage signal
4. 论文补充（第一版）
   - path_priority.py：FirmAgent-inspired sink-distance proxy（propagation index gap +
     guard 数量 + hops），coverage chain ordering
   - input_dependency 信号接入 oracle verdict 证据；不冒充 taint
   - dynamic_poc_assist packet 加 propagation_evidence / input_dependency / path_priority
   - taint_assist.py：专用 LLM taint verdict + bounded PoC candidates；suggest_for_folder
     include_taint=True 可选接入
   - mutation_knowledge.py：RepairKnowledge 的 failure-signature 策略统计；
     field_guard/schema/length 按 knowledge strategy_order 实际执行重排
5. batch/truth
   - auto_batch checkpoint 每 record 原子写；--resume 复用 auto-loop；truth 错误容错
   - AC20 真值集、AC15/AC18 truth 统计与合并证据

## 关键提交

- AC15 lost7 / endpoint: 86ce766, c35173d
- AC20 full: a44181c; C0002: f4faf0c; auto_endpoint: 1f59d49
- AC18 profile/results: a418627, 63fae63, 87bc06a
- batch checkpoint/resume: e3b47a6
- path priority: 1bcd6d2
- input dependency: 576edde
- LLM context taint: 85dc749, d070ba6, 5a5249e
- mutation knowledge/order: 919162b, a5342da
- oracle evidence: 1ac9176
- env retry: 963ee3d, 89338cc

## 已知边界 / 未来可继续

- recell 未到 100%；各固件仍有 no_positive（AC15 12、AC20 2、AC18 10）
- sink-distance 仍是 propagation-based proxy，不是完整 CFG shortest path
- input_dependency 是 differential coverage 代理，不是完整 taint dataflow
- taint_assist 模块已实现/测试并可选接入 PoC assist；尚未在自动批量循环默认启用 LLM calls
- AC15 old5（GetParentControlInfo/formsetUsbUnload/formSetSambaConf/fromSetWirelessRepeat/
  fromSetIpMacBind）用旧 endpoint report 重跑 0/5，未找到新 positive
- AC20 2个 no_positive（form_fast_setting_wifi_set, saveParentControlInfo）仍待深挖

## 证据入口

- docs/evidence/2026-12-27-ac15-remaining14/combined-summary.json
- docs/evidence/2026-12-27-ac20-autobatch-v7/batch-summary.json
- docs/evidence/2026-12-27-ac18-autobatch/batch-summary.json
- docs/evidence/2026-12-27-ac15-lost7-oldreports-recovered/
- docs/evidence/2026-12-27-AC20-AutoEndpoint-Missing-Test.md
