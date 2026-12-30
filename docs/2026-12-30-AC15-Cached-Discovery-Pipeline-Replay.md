# AC15：缓存 discovery/repair 的完整 pipeline 回放

日期：2026-12-30。目标是用最终代码验证 **repair → accepted → dynamic、逐
report/逐 chain 生命周期** 的完整 pipeline 路径，同时遵守当前模型不可用的
限制。本轮明确是**缓存回放**：

- discovery 复用 v3 的 `discovery.json`；
- repair 第一次 chat 调用返回 v3 已记录的 accepted adapter；
- 不发起任何网络 LLM 请求；`network_llm_calls=0`、`replayed_chat_calls=1`；
- 仍是 **runtime-assisted**（shim + NVRAM + LD_PRELOAD），不是 strict；
- 不是 fresh LLM discovery/repair 结果；fresh 重跑仍需可用模型。

## 输入与回放方式

- rootfs：`ac15-rootfs-clean-round39` 的独立干净副本；
- reports：35 份原始 `report.json`（不含旧 dynamic 输出）；
- 缓存 discovery：`docs/evidence/2026-12-30-ac15-full-pipeline-v3/out/discovery.json`，
  SHA-256 `fa5ceca07341d2893317aeefa877382c14efb87a442e8b879638b6ef3411eec6`；
- 缓存 accepted adapter：`docs/evidence/2026-12-30-ac15-full-pipeline-v3/out/accepted-adapter.json`，
  bytes SHA-256 `6e1843f265e0cb7f4fbbcdd5612a29f7bc564e2415ba1bd1b092b18055d07499`，
  规范 SHA-256（`json.dumps(..., ensure_ascii=False, sort_keys=True)`）
  `338b7dbf0506811ddd5cfc2d8e40fabb84d5fe08cc9a1cc21f161ec65fa64a7e`；
- 最终运行由 `run_local_pipeline` 执行：缓存 discovery 注入后，实际重新走了
  确定性 runtime asset 尝试、repair、acceptance 和 dynamic；
- 只有第一次 repair chat 返回缓存的 accepted adapter；之后的额外 chat 调用
  会直接失败，防止静默调用模型。

完整脚本：`docs/evidence/2026-12-30-ac15-cached-discovery-pipeline/ac15_cached_discovery_pipeline.py`。

## 首次尝试：确定性修复不足

先做了一个更严格的“不回放 repair 响应、只允许确定性 runtime asset 注入”的
尝试：

- 第 1 轮 wait_port 失败后，确定性注入复制了 `libnvram_shim.so`、`nvram`，
  但只给 `/bin/httpd` 增加 `LD_PRELOAD`；
- 第 2 轮仍 wait_port，随后调用 replay chat 时按 fail-closed 抛错；
- 结果 `runtime_repair_failed`、`budget_exhausted`，27.8s；没有动态结果；
- 这说明 v3 accepted adapter 还需要 `/bin/cfmd` 的 LD_PRELOAD；最终回放
  通过返回已记录的 accepted adapter 完成修复。

失败尝试保留在
`docs/evidence/2026-12-30-ac15-cached-discovery-pipeline/attempt-deterministic-only/`。

## 最终结果

```text
stage = dynamic_done
record_count = 32
positive_count = 12
verdict_totals = dynamic_crash: 18, dynamic_unverified: 0,
                 dynamic_no_crash: 36, dynamic_confirmed: 0
service_restart_count = 19 (12 report + 7 chain)
rows = 238
row_statuses = no-crash: 220, crash: 18
identity_verified = 238/238 (verified_false = 0)
runtime_assisted = true
dynamic_support_profile_enabled = false
dynamic_profiles_used = []
elapsed_s = 1566.0
```

- accepted adapter 与 v3 **结构相等**，bytes SHA 和规范 SHA 都相同；
- 32 个 record 与既有 auth replay 的 12 个 positive、18 crash、0 unverified
  一致；19 次重启（12 report + 7 chain）全部 executed、identity verified；
- 结果仍为 runtime-assisted；`support_profile_enabled=false`、
  `runtime_profiles_enabled=false`、`auto_hints_enabled=false`、hints 为空、
  runtime profile 为空；coverage/init probe/firmagent 均关闭；
- truth 仅作上下文：35 total / 32 tested / 12 found，recall 0.375；
  **precision null**（无负例集）。

## 校验

- `evidence_validator.validate_pipeline_result`：`ok=true`、`errors=[]`；
  唯一 warning 是 `runtime-assisted host assets or LD_PRELOAD were used;
  this is not a runtime-independent run`；
- validator 看到完整 pipeline metadata、dynamic records 和逐 record
  `dynamic_support_profile_enabled=false`；
- `accepted-adapter-comparison.json` 记录与 v3 的 bytes/规范 SHA 对照。

## 口径与限制

- 这是“最终代码对 v3 缓存 discovery/repair 的完整 pipeline 回放”，不是
  本轮重新调用了 LLM 的 fresh discovery/repair；
- AC15 仍使用 shim/NVRAM/LD_PRELOAD，不是 strict profile-less；
- 需要可用模型后重新执行 fresh discovery → repair → accepted → dynamic，
  才能把同一 12 positive 结果升级为 fresh LLM 证据；
- 本结果不计算 precision，1 个 positive 也只是 discovery verdict，不是真值
  覆盖率的替代。

## 证据

- `docs/evidence/2026-12-30-ac15-cached-discovery-pipeline/final/summary.json`
- `.../final/out/result.json`、`result-replay.json`、`repair.json`
- `.../final/out/validation.json`、`truth-comparison.json`
- `.../final/out/identity-summary.json`、`rows.json`
- `.../final/out/accepted-adapter.json`、`.../accepted-adapter-comparison.json`
- `.../final/run.log`
- `.../attempt-deterministic-only/`
