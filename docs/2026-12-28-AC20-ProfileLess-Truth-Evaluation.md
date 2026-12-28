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
