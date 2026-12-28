# 论文驱动的动态验证改进记录（2026-12-28）

参考先前论文包：`D:\chatgpt\papers\firmware-agent\`（13 篇 PDF）。

## 我们刚修掉的真实动态问题

Tenda AC18 blind v2：dynamic verdict 为 dynamic_unverified，很多人会理解成“动态证据不足”。
但 dynamic.json 实际是 **no-listener=5，control=no-listener 服务没起来**：
accepted adapter 用的是 br0 192.168.0.1，我们动态验证却用了默认 127.0.0.1。

修复：从 accepted adapter 自动推导 host/port（priority: wait_port → http_request → dummy CIDR → fallback），
`--host` 可省略。v4 不传 host：自动 `effective dynamic host: 192.168.0.1`，
两条记录由 dynamic_unverified 变为 **dynamic_no_crash**。

这说明：动态验证之前，服务可达性是必须先过的一关；否则“unverified”会掩盖真实结论。
这与 FirmCure 的 runtime obstacle / service interactivity 思想一致：
**reachability / rehosting health 是一等公民，不能把环境问题算到候选函数头上。**

## 论文要点 → 我们的对应

| 论文（2026-12-18 论文包） | 关键方法 | 对应我们的/缺口 |
|---|---|---|
| FirmAgent（NDSS 2026） | fuzzing 收集 runtime input points → LLM taint → 另一 Agent 精修 PoC；182 vuln / 91% precision | 我们有静态 report→endpoint→payload，已有 dynamic_confirmed 证据；**还缺** fuzzing 驱动的输入点/覆盖反馈和 PoC 精修循环 |
| FirmCure（arXiv 2026） | Adaptive Perception Inference + Reflective Synthesis + Autonomous Runtime Intervention；100% port open，90.5% service interactivity | 我们用 adapter 修启动环境 + host/port 自动推导；**还缺** 全系统 rehosting、持续运行时监控/故障自动诊断 |
| IRIS（ICLR 2025） | LLM 推 taint 规格 + 上下文分析，降低静态误报 | 我们用动态结果/acceptance 门控确认；**还缺** LLM validator 对静态链的上下文反证 |
| RepoAudit（ICML 2025） | validator 验证 data-flow facts、路径条件 | 我们有 dynamic ledger/evidence 门控；可借它的 validator 思路对 `dynamic_no_crash` 做“路径条件是否满足”复核 |
| SaTC（USENIX 2021） | 前端/后端共享 input keywords 找 web input entry + targeted taint | 我们的报告里已有 input param/sink；**还缺** 从 keyword/前端输入自动补全 |
| FirmHive / FORGE | 多 Agent、递归/反馈式工具循环 | 我们的 StagedDiscovery→Composer→Repair 已是反馈循环；**还缺** 多决策路径/更大预算的路由 |

## 现在已落地

1. 动态前从 accepted adapter 推导实际 host/port；显式 --host 可覆盖
2. 若仍 no-listener，不再假设是候选问题——先视作 runtime precondition 失败；v4 Tenda 已由 no-listener → no_crash
3. 记录正确的动态 verdict 口径：dynamic_no_crash ≠ 无漏洞；dynamic_unverified ≠ false negative of vuln

## 基于论文的下一步（还没做）

- 借 FirmAgent：把 no-crash 的请求加入反馈/小型 fuzz（或覆盖）循环，生成/精修后续 payload；目前只做现有 report 的静态 payload 尝试。
- 借 FirmCure：增加动态前 health gate 的显式记录（listener/控制面/基础 GET）；对 no-listener 自动尝试 host/port 候选而不是直接给 unverified。
- 借 RepoAudit/IRIS：为 no-crash/unverified 加一个 validator 复核输入路径与证据，减少误报/漏报。
- 扩大 blind 样本和 truth 标注，才能报 precision/recall。

注意：本文仅记录论文带来的设计依据与已做改动，未声称复现论文全部方法或指标。


## 追加：显式 reachability precondition（2dd3e9c）

`new_firmware_runner.run_new_firmware_live` 在 host 推导后先用 TCP 连接检查 host:port；
不可达直接返回 `stage=dynamic_precondition_failed / status=service_unreachable`，不调用 auto_loop，
也不再把它算成候选的 dynamic_unverified。测试：643 passed / 4 skipped。


## FirmCure 三段式落地（2026-12-28 晚）

见 `docs/2026-12-28-FirmCure-Startup-Plan-Integration.md`：structured_context 现在生成 minimal_startup_plan，并进入 AdapterComposer 与 AutoRepair 的 prompt；M32 v9 smoke 2/1。
