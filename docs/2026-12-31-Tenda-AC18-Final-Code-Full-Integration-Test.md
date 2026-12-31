# Tenda AC18 最终代码 Full Integration Test（6 case 之外的补充验证）

日期：2026-12-31。目标：在当前最终代码上，用一台不在 6 case 基准内的
Tenda AC18，做完整的静态报告队列 → 动态验证，检查工具在额外目标上是否
保持稳定、是否能改善 truth 命中。

## 口径先说清楚

这次不是“从未接触过的新固件盲测”，也不是 strict/fresh：

- **静态部分复用历史 36 份 AC18 report**，没有重新跑 IDA 静态反编译；
- **adapter 复用**历史 `2026-12-29-ac18-truestrict-v1/accepted-adapter.json`；
- rootfs 使用历史 blind rootfs（从干净 snapshot 恢复）；
- 根文件系统里已有 `/lib/libnvram_shim.so`，accepted adapter 通过
  `QEMU_SET_ENV=LD_PRELOAD=...` 运行 cfmd/httpd；
- 本次 **LLM 调用 0 次**，fresh discovery/repair 都未执行；
- 这是 **runtime-assisted**，不是 runtime-independent/strict；
- 但 support/runtime profile、auto hints、init probe 均关闭，coverage feedback
  开启，service identity 记录关闭。

严格来说，当前 VM 上没有其它同时满足“完整 static reports + 可跑动态”的
新目标：TEW818 只有一个 unresolved report，AC68U full-static keep=0，LN1400/
Slate7Pro 没有现成 reports。因此本轮先做了 AC18（6 case 之外的补充目标）的
全量动态复验；真正的未见固件 fresh static+dynamic 仍需要先补齐静态报告。

## 测试配置

| 项目 | 值 |
| --- | --- |
| 目标 | Tenda AC18 |
| rootfs | `/home/vboxuser/cross-fw/tenda-ac18-blind/rootfs`（从同一目录的 clean snapshot 恢复） |
| binary | `/bin/httpd`，ARM32 little-endian |
| reports | 36 个静态 report，拷贝到 `/home/vboxuser/ac18-final-reports` |
| 静态输入 | 36/36 decision=keep，dynamic_queue 共 61 行 |
| adapter | 历史 AC18 accepted adapter，复用 |
| flags | support profile=false，runtime profile=false，hints=false，init_runtime_probe=false，coverage_feedback=true，service_identity_record=false |
| runtime assistance | `libnvram_shim.so` + `LD_PRELOAD`，runtime-assisted |
| LLM calls | 0 |
| rootfs 恢复 | 从 `tenda-ac18-blind/rootfs.snapshot` 恢复；测试过程中挂载 proc/sys，最后释放 |

备注：在最终配置前，先用小 rootfs 直接跑过两次，因历史 blind rootfs 的运行时
状态缺失而 port timeout；随后改为恢复真正的 blind rootfs，并在 AdapterExecutor
阶段对齐完整 pipeline 的 proc/sys 挂载与 30s timeout。失败的尝试日志保留在
证据目录的 `attempt-*` 文件中，不作为最终结果。

## 最终结果

- `stage=dynamic_done`，`status=dynamic_done`；
- **36 records**；
- **22 positive functions**；
- service restarts：8；
- 初始动态 verdict 合计：
  - `dynamic_confirmed=0`；
  - `dynamic_crash=5`；
  - `dynamic_unverified=7`；
  - `dynamic_no_crash=49`；
- coverage feedback：
  - `folders_planned=32`；
  - `folders_skipped_positive=4`；
  - `folders_attempted=32`；
  - positive functions 18；
  - `errors=[]`；
- runtime repair：accepted，rounds=1（复用 adapter，未调用模型）；
- 墙钟约 **54.6 分钟**，result 记录的 elapsed_s 为 **3326.4s**，summary 记录
  3273.3s（系统时钟在长任务中出现了几十秒差异；以实际 wall time 约 55 分钟计）。

### 22 个 positive 函数

`GetParentControlInfo`、`addWifiMacFilter`、`formExpandDlnaFile`、`formSetCfm`、
`formSetFirewallCfg`、`formSetPPTPServer`、`formSetPPTPUserList`、
`formSetQosBand`、`formSetSpeedWan`、`formSetVirtualSer`、`formWifiBasicSet`、
`formWifiWpsOOB`、`form_fast_setting_wifi_set`、`fromAddressNat`、
`fromAdvSetLanip`、`fromDhcpListClient`、`fromNatStaticSetting`、
`fromSetRouteStatic`、`fromSetSysTime`、`fromSetWirelessRepeat`、
`saveParentControlInfo`、`setSmartPowerManagement`。

其中初始动态直接 positive 4 个，coverage feedback 追加 18 个。

## 与历史 run 和 truth 对比

历史 AC18 truestrict：

- positive_count=21；
- truth_tested=32，TP=19，FN=13，recall=19/32=59.38%；
- truth 未测 3 个。

本轮最终代码：

- positive_count=22；
- truth_tested=32，**TP=22，FN=10，recall=22/32=68.75%**；
- truth 未测仍为 3 个；
- unlabeled prediction=0；
- 新增命中的 truth：`formWifiWpsOOB`、`fromSetSysTime`、
  `fromSetWirelessRepeat`；
- 丢掉的旧 positive：`fromAdvSetMacMtuWan`、`sub_7343C`（两者均不在 truth
  标签集内，因此不是 truth 漏报增加）。

因此这次额外目标上：

> **36 records 保持；positive 21→22；truth 命中 19→22（32 个已测 truth）；
> 已测 truth recall 59.38%→68.75%；没有新增 truth 漏报。**

但它仍是 runtime-assisted、adapter 复用、static reports 复用的补充验证，
不是 strict/fresh 泛化结论；也不能据此声称任意新固件自动通用。此外这是
单次完整 run，未做第二次重复，且 discovery/repair 未重新执行，因此
21→22 的变化包含运行时波动可能，不能单独作为代码因果结论。

## 证据

- `docs/evidence/2026-12-31-ac18-final-fulltest/result.json`
- `docs/evidence/2026-12-31-ac18-final-fulltest/summary.json`
- `docs/evidence/2026-12-31-ac18-final-fulltest/score.json`
- `docs/evidence/2026-12-31-ac18-final-fulltest/run.log`
- `docs/evidence/2026-12-31-ac18-final-fulltest/ac18_final_fulltest.py`
- `docs/evidence/2026-12-31-ac18-final-fulltest/score_ac18.py`
- 历史对照：`docs/evidence/2026-12-29-ac18-truestrict-v1/`
- 尝试记录：`docs/evidence/2026-12-31-ac18-final-fulltest/attempt-*`
