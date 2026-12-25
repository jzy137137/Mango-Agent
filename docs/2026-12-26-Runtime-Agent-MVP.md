# Mango Runtime Agent MVP — 接入本地 Qwen 模型

日期：2026-12-26。

## 1. 本地模型

已用仓库的本地部署启动：

- runtime: `local-model/llama.cpp/llama-server.exe` (llama.cpp b13599, CPU)
- model: `qwen2.5-7b-instruct` GGUF Q4_K_M, 4.7GB
- endpoint: `http://127.0.0.1:18080/v1`（OpenAI-compatible `/v1/models`, `/v1/chat/completions`）
- config: `local-model/config.local.7b.live.json`
- 3B fallback: 18081（`config.local.3b.json`，未启动）

服务没有已配置的 API key；`chat_completion` 在 `api_key_env` 未设置时不发 Authorization，localhost-only 即可。

## 2. 新模块

`mango/dynamic/runtime_agent.py`：

- `chat_completion(config, messages)`：直接调用 OpenAI-compatible 本地 endpoint，读取 `llm_base_url` / `llm_model`
- `extract_json_object(text)`：容忍 ```json code fence 和少量前后文本
- `RuntimeAction(name, description, run, destructive=False)`
- `RuntimeAgent(config, actions, probe, goal_check, max_rounds, allow_destructive)`：
  - 每轮先 `probe()` 得状态
  - 把 `state + 动作白名单 + 最近历史`发给模型
  - 模型只返回一个允许的 action 名 + reason + expect
  - 不在白名单/破坏性未允许 -> 记录 model-error，不执行
  - 执行 action -> 重新 probe -> 写 history
  - 达到 goal 或 rounds 预算结束，结果 JSON 包含 state/history/elapsed
- CLI（单步决策 smoke）：

```powershell
python -X utf8 -m mango.dynamic.runtime_agent `
  --config local-model/config.local.7b.live.json `
  --state <state.json> --actions <actions.json>
```

## 3. 真实 7B smoke

给模型的状态是 LN1400 场景：lighttpd_listening=false、syseventd_running=false、
CheckAdminPassword3 invalid、HTTP `_ErrorUnauthorized`。白名单有 5 个 action。

模型实际返回（`decision.out`）：

```json
{
  "action": "start_syseventd",
  "reason": "JNAP auth requires sysevent state",
  "expect": "syseventd_running check should pass after starting syseventd"
}
```

这验证了本地模型请求链路 + allow-list 验证 + JSON 解析，且选择符合我们在 LN1400 上的手工经验。

## 4. 安全边界（MVP）

- 模型**没有 shell**，只能从 `RuntimeAction` 白名单选名字
- `destructive=True` 的 action 需要 `allow_destructive=True` 才可执行
- 成功判定由 `goal_check(state)` 的观测决定，不是模型自称完成
- 历史保存 `state_before`、decision、result、`state_after`，便于复核
- 目标 adapter 仍需负责快照/回滚（当前通用模块不自己管理）

## 5. 还没接上的部分

- 还没有把 LN1400 的 probe/action 执行器接成实盘 adapter（目前是单步决策 smoke）
- 需要把实际动作写成 `RuntimeAction.run`：start_syseventd、link_jnap_libs、make_var_runtime_dirs、init_syscfg_defaults 等
- 之后要用干净 LN1400 rootfs 做一次无提示重跑验收，再跑 held-out 固件
- 目标：从 raw rootfs 起，模型自主走到 `CheckAdminPassword3 OK` + JNAP action schema 验证点

## 6. 测试

- `tests/test_runtime_agent.py` 覆盖：
  - JSON code fence/prose 解析
  - allow-list 动作选择 → probe → goal_check → history
  - 非法 action 拒绝
  - destructive 默认阻止
  - max_rounds budget
- 全量：**452 passed / 2 skipped**

## 7. 证据

- `docs/evidence/2026-12-26-runtime-agent-smoke/ln1400-state.json`
- `docs/evidence/2026-12-26-runtime-agent-smoke/actions.json`
- `docs/evidence/2026-12-26-runtime-agent-smoke/decision.out`
