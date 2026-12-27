# 新固件自动闭环 Round 5：StagedDiscovery 真实成功，AdapterComposer timeout

日期：2026-12-27（goal-d096d929 Round 5）。

## 结果

- 本地 Qwen 7B 在 18080 重启后，**StagedDiscoveryAgent 真跑成功**：
  - status `facts_extracted`
  - service_script `etc/rc.d/rcS`
  - elapsed 238.1s
  - input: D:\chatgpt\cross-fw\dlink-dir825\rootfs
- 随后用这份 staged JSON 直接调 `AdapterComposer.compose(staged)`：
  - 模型请求超时（300s）
  - status `adapter_invalid`
  - error `RuntimeAgentError: local model request failed: timed out`
  - adapter actions 0
- 因此当前已经拿到 fresh staged facts，但仍未拿到 fresh compose adapter。
- 前一轮已有的 zero_hint accepted adapter 和 AutoRepairLoop accepted path 仍可工作（Round 4）。

## 重要环境细节

- 旧的后台启动 job 还持有 Qwen server；kill 之后 Stage1 才成功（之前两次连接重置/超时）。
- Qwen server 用 `local-model/scripts/start-local-model.ps1 -Model 7b -Port 18080 -Context 8192 -Background`。
- `AdapterComposer` 对同 staged 的 compose 请求 300s 超时，可能是上下文/并发/模型速度问题；下一轮要重试或缩减 prompt/配置。

## Evidence

- docs/evidence/2026-12-27-new-firmware-dir825-stage1/staged-result.json
- .../staged.log
- .../compose-result.json
- .../compose.log
