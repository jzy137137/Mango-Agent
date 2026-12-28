# AC20 profile-less 盲测的 truth-based 评测

日期：2026-12-28。对象：clean profile-less AC20 strict-blind v5（cd13821）。
注意：运行本身没有传 truth；这是事后用 `data/truth-ac20.json` 做离线评测。

## 结果

- 与旧 AC20 truth19/v7 相同的 11 个 tested functions：
  **TP=6 / tested truth=11 = 54.5%**
- 旧 profile-assisted baseline：**9/11 = 81.8%**
- 漏报（旧 baseline 命中、本次未命中）：
  - formSetPPTPServer
  - GetParentControlInfo
  - setSchedWifi
- 本次命中的 6 个：formSetFirewallCfg, formSetPPTPUserList,
  fromSetRouteStatic, fromSetSysTime, fromSetWifiGusetBasic, setSmartPowerManagement
- 这 6 个都在旧 truth 正例名单中。
- precision：没有完整负例 truth，不能从这组数据报查准率（不能拿“6 个都在 truth 名单”替代 precision）。

## 结论

- profile-less 已能 accepted→dynamic_done，但**查全率从 81.8% 掉到 54.5%**。
- 不能因为“profile-less 成功”就宣称通用性已经足够；下一步要专门修这 3 个漏报
  （例如 network_host_hints 只给 host，没给 bootstrap/auth 线索；旧 profile 还提供 main.html/鉴权路径等）。
- 这也是当前长期 goal 仍 active 的关键原因。


## 重要更正：旧 9/11 的口径不一致

重读 `docs/evidence/2026-12-27-ac20-autobatch-v7/batch-summary.json` 发现：
旧 `status=positive` 的 9 个里，`formSetPPTPServer` 和 `setSchedWifi` 的 `dynamic_verdicts` 实际是
`dynamic_no_crash=2`（positive_chains 甚至没有 verdict 字段）。也就是说旧 9 不是严格 crash-recall。

严格按 **dynamic_crash**：
- 旧：7 个 crash 命中 / 11 tested truth = 63.6%
- profile-less v5：6 个 crash 命中 / 11 = 54.5%
- 在旧 crash-positive 的 7 个中：旧 7/7，新 6/7 = 85.7%；唯一漏的是 GetParentControlInfo。
- 旧还有 2 个 no-crash 被算 positive；新这 2 个分别是 unverified/no_crash，不能用旧 9 直接作分母。

所以后续查全提升目标应锁定：GetParentControlInfo 的 dynamic_crash（其余 6 个已与旧一致）。
旧的“9/11”应标注为 status-positive 口径，混合了 crash 与 no-crash。
