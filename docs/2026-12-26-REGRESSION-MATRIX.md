# 2026-12-26 全量回归矩阵（fixed accepted adapter + fresh rootfs）

方法：从既有 accepted evidence 取 solved adapter（或重建的 LN1400/DIR615 auth adapter），
在重新解包的 fresh rootfs 上跑 AutoRepairLoop；max_rounds=1，固定 formal acceptance；0 LLM calls。

| target | result | rounds |
|---|---:|---:|
| LN1400 | accepted | 1 |
| DIR615 C2 | accepted | 1 |
| DIR825 | accepted | 1 |
| Tenda AC18 | accepted | 1 |
| Edimax BR-6478AC V2 | accepted | 1 |
| DIR816L 2.06 | accepted | 1 |
| D-Link M32 | accepted | 1 |
| D-Link R32 | accepted | 1 |

## 说明

- LN1400 acceptance: CheckAdminPassword3 `result=OK` + `isPasswordValid=true`。
- DIR615 acceptance: 登录后 index 页 `Internet Connection Setup Wizard`。
- 其余 acceptance 为既有证明（DIR825 index.asp+file_exists /tmp，其余 http_status 200）。
- DIR825 第一次失败：`bind: Address already in use` — LN1400/DIR615 成功运行留下的 qemu 仍占 80；
  `pkill qemu` 后同一目录/同一 adapter 重跑 **accepted**。这是宿主机回归 harness 的清理问题。
- 这轮是 fixed-adapter 回归，不是重新 StagedDiscovery/DeepSeek compose；证明已接受的实现能在 fresh rootfs 重放通过。
- 未做 TEW818 / ASUS 新固件 blind。

证据：docs/evidence/2026-12-26-regression-matrix/。
