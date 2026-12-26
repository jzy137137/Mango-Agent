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


## 8. LN1400 无提示 live acceptance（已完成）

2026-12-26：从原始 `FW_LN14_1.0.14.216698_prod.signed.img` 重新 `unsquashfs -o 8388608`
得到干净 `rootfs-agentclean2`（无 qemu 复制、无 dirs/tr069/syscfg），只提供：
- `LN1400AgentAdapter` 的 9 个白名单 action 与 probe state
- 本地 Qwen2.5-7B（`127.0.0.1:18080/v1`）
- 没有给逐步提示

模型 10 轮 / 570.6s 自主完成：

1. create_runtime_dirs → ok
2. init_syscfg → ok=false (rc127: /qemu-arm-static 不存在)
3. install_qemu → ok
4. init_syscfg 重试 → ok
5. link_jnap_libs → ok (linked 48)
6. set_admin_user → ok
7. set_admin_password → ok
8. unlock_admin → ok
9. start_syseventd → ok
10. start_lighttpd → ok

最终 probe:
- qemu_arm_inside / tr069_jnap_libs / runtime_dirs / syscfg_initialized all true
- admin_user_set / admin_password_set / admin_unlocked all true
- syseventd_running true、lighttpd_listening true
- CheckAdminPassword3 -> `OK`
- StopBlinkingNodeLed string payload -> `_ErrorInvalidInput`
- `schema_blocked=true`、`stop_action_recognized=true`、`done=true`

结果：`docs/evidence/2026-12-26-runtime-agent-live/result.json`、`run.log`

本轮发现并修正的 adapter 问题（均来自干净 rootfs 实测）：
- `/proc/*/cmdline` 是 NUL 分隔，不能按空格拼的 token 匹配（先前 syseventd 已启动却误报 false）
- stale `/tmp/var/run/syseventd_fork_helper.pid` 会使 syseventd 下一次启动时清理退出；start 前需删
- `isvalidauth` 读 unprefixed `http_admin_password`，不是 system_defaults 里显示的 `$http_admin_password`；
  需 `syscfg set http_admin_password <hash>`（从 defaults 取 hash）
- CheckAdminPassword3 会累计失败次数，只能在 syseventd+lighttpd 都 ready 后再 probe auth，避免自锁

注：这次运行是在干净 **rootfs 副本**上（隔离）完成；自动 snapshot/rollback 还没做成通用机制。没有 destructive action（无 FactoryReset2）。


## 9. Snapshot / rollback（2026-12-26 补）

- `mango.dynamic.runtime_agent.DirectorySnapshot(root)`：
  - `create()`：全量 `shutil.copytree(..., symlinks=True)` 到 `<root>.snapshot`
  - `restore()`：删除当前 rootfs，从 snapshot 恢复
  - 拒绝 snapshot path == root
- `LN1400AgentAdapter` CLI 新增 `--snapshot`：
  - 运行前 snapshot
  - 若 `status != done`（model-error/budget_exhausted）或中途异常：自动 restore，并写 `rolled_back=true`
  - 成功则保留 snapshot 路径记录
- 单测覆盖 snapshot → 修改/删除 → restore 恢复原内容。
- 说明：本次 LN1400 无提示 acceptance 是在**干净 rootfs 副本**上跑的（隔离）；`--snapshot` 是随后补的通用失败回滚机制，尚未在另一次失败 live-run 中实跑，但单测通过。
- 全量测试：**456 passed / 2 skipped**（snapshot 单测加入后）。


## 10. PayloadAgent 初版（2026-12-26）

`mango/dynamic/payload_agent.py`：
- 状态 = `action + current_payload + latest observation + history`
- 模型返回 `{payload: {...}, reason, expect}` 或 `{give_up:true}`
- `send(payload)` 由 adapter 提供，`goal_check(observation)` 只用证据判成功
- 记录每轮 payload/observation；额度/错误给明确 status

真实 7B smoke（用旧 live 请求得到的真实观察作为 step 输入，不是重新打 HTTP）：
- initial `{"delayTimer":";id>/tmp/led_pwn;#"}` → `_ErrorInvalidInput: Invalid string member value`
- 7B 第一轮建议把结构包进去了： `{"action": "nodes/setup/StopBlinkingNodeLed", "current_payload": {"delayTimer": "'; /bin/bash -c ... #"}}`
  —— 不符合“payload 只能是请求体”的约定，payload agent 应更严格拒绝/纠正（后续改进）
- 下一轮给了字符串变体 `{"delayTimer":"'); /bin/bash -c 'echo $(id) > /tmp/led_pwn' #"}` → 同一 schema 拒绝
- 结论：payload iteration 框架能跑，但 7B 第一次没有找到绕过；没有新的动态命中。整数 schema 仍是 blocker。
- 证据：`docs/evidence/2026-12-26-runtime-agent-payload/`。


## 11. Endpoint/action discovery（2026-12-26）

`mango/dynamic/jnap_endpoints.py`：
- `discover_action_urls(rootfs)`：静态扫描 `.lua` 里 `http(s)://*.linksys.com/jnap/...` 的 JNAP action URL
- `find_actions_for_name(urls, name)`：把 Lua 静态候选函数（如 `_M.stopBlinkingNodeLed`）按最后一段归一化到 action URL
- 在保存的 LN1400 `setup_server.lua` 上验证：发现 **27 个** action URL；`_M.stopBlinkingNodeLed` 唯一匹配
  `http://linksys.com/jnap/nodes/setup/StopBlinkingNodeLed`
- 边界：这是 source-derived action 候选，仍需动态请求确认是否存在/需要 auth；不是 endpoint proof。
- `PayloadAgent` prompt 也收紧：要求 `payload` 必须是原始 HTTP body 对象，不能套 `action/current_payload/observation`。


## 12. 完整验收复跑（2026-12-26，rootfs-agentaccept3）

用户要求重新完整验收后，再次从原始 `FW_LN14_1.0.14.216698_prod.signed.img` 用
`unsquashfs -o 8388608` 解出全新 `rootfs-agentaccept3`（无 qemu 复制、无 tmp/var、
无 usr/sbin/tr069），用同一个 qwen2.5-7b-instruct + 9 action adapter 无提示跑完：

- **status=done / rounds=10 / elapsed_s=225.9**
- 序列与第一次验收一致，包含 round2 init_syscfg 因缺 qemu 失败 → round3 install_qemu →
  round4 init_syscfg 重试成功
- 最终：admin_check=OK、stop_action_recognized=true、schema_blocked=true、
  stop_probe_result=_ErrorInvalidInput、done=true
- 证据：`docs/evidence/2026-12-26-runtime-agent-live-repeat/result.json` / `run.log` / `summary.json`
