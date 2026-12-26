# Hybrid Discovery 五块补齐（2026-12-26）

## 1. 自动 repair loop — `mango/dynamic/repair_loop.py`

`AutoRepairLoop`: preflight -> snapshot -> AdapterExecutor -> formal acceptance；
失败将 structured failure（status/history tail/acceptance/process_tails）与
facts/briefing/previous_adapter 发给 DeepSeek，解析新 adapter -> validate -> 再试。
支持 max_rounds；全失败/模型异常返回 budget_exhausted 并留 trace。
（chat 目前是注入的 OnlineChatClient，ledger 可共享）

## 2. 正式 acceptance — `adapter_executor.evaluate_acceptance`

adapter 可带 `acceptance` list (all must pass):
- `http_body_contains {text}`
- `http_body_contains_all {texts}`
- `http_status {status}`
- `file_exists {path}`

`AdapterExecutor.run` 执行完自动评估；CLI 将 accepted/executed 视为成功，
acceptance_failed 会 rollback。这样 HTTP 200 登录页不会被误判；必须明确
写 `http_body_contains index.asp` 之类条件。

## 3. 自动认证/运行态 precondition hints

briefing 新增：
- `nvram_defaults`: 例如 `etc/nvram.default`
- `login_page_candidates`: e.g. `www/login.asp`

Composer prompt 增加提示：nvram.default 可能需生 runtime conf
(如 var/etc/nvram.conf)；login 页要提取 form 字段，GET / 200 不等于认证。
同时在 keyword priority 加 nvram/login。

## 4. 全局预算 + 沙盒清理

- OnlineChatClient 新增 `ledger_path`：持久化 calls/total_tokens/usages，
  多个 client（跨轮运行）共享同一预算；超限抛 OnlineBudgetExceeded。
- AdapterExecutor CLI：`sysv_shm_ids()` 记录开始前 shm；失败 rollback 前
  `cleanup_new_sysv_shm()` 只清理本轮新增的 SysV shm 并写 cleaned_shm。
- AutoRepairLoop 每个 attempt 同样记录/清理 shm。
- 子进程由 terminate_children 处理；copy2 保留执行位；qemu 自动识别。

## 5. 安全边界

- CLI 默认要求 `--snapshot` 才允许 mutating step（否则 policy_blocked）
- `copy_host_file` 默认只允许 `/usr/bin/qemu-*` host source；
  其他源需 `--allow-host-source <prefix>` 显式开放
- 支持 --allow-unsandboxed 仅用于本地实验（显式）
- 支持 allowed step kinds 白名单，`preflight` 会检查 kind/复制源/可执行入口

## 测试

新增 tests:
- evaluate_acceptance / http body / file
- AutoRepairLoop: initial fails acceptance -> fake repair -> accepted
- OnlineChatClient ledger persistence & budget exceeded
- CLI policy_blocked without snapshot
- qemu arch/ELF hints, placeholder var, nvram/login hints...

全量：**492 passed / 4 skipped**。

## 尚未做

- 五块尚未在第三台完全未见固件上端到端复验；
- precondition hints 仍需要 model 实际使用（nvram/login 自动生成未完全证明）；
- AutoRepairLoop live with DeepSeek on a new firmware pending。
