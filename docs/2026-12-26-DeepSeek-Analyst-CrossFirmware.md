# DeepSeek Analyst Harness 跨固件严格盲测

日期：2026-12-26。目标：在 AC68U 之外做 2–3 个不同系列固件的严格盲测。

## 方法

- 正式模块 `mango/dynamic/deepseek_analyst.py`（DeepSeekAnalyst）
- host driver：`runs/run_analyst_crossfw.py`，attempt/shell 回调走 SSH 到 VM
- 每个 target：fresh rootfs（从 `rootfs.snapshot` 恢复）、initial adapter = 原始 `*_compose1` 的 adapter 字段
- **无 AC68U 专项 hints / 无人工 nudge / 无路径提示 / 不手工改 adapter**
- 固定 acceptance = `http_status 200`；默认 20 calls / 200k tokens（DIR816L 第二次 40 / 400k）
- 失败时自动做：补 `/dev/nvram`、wait_port timeout→40、HTTP 入口 fallback（通用候选）

## 结果

| target | 结果 | calls | total tokens | 说明 |
|---|---:|---:|---:|---|
| DIR-825 Rev.B | **accepted** | 16 | 130,153 | endpoint fallback `/login.asp` → `/login.cgi`，HTTP 200 |
| DIR-816L 2.06 | budget_exhausted | 27 | 412,300 | 卡在 `xmldb` 启动（无参数 rc=255 usage）；第二次 40/400k 还没收束 |
| Tenda AC18 | budget_exhausted | 20 | 193,951 | `start_httpd` wait_port 超时（40/60s 都不行）；缺 cfmd/nvram 运行态 |

DIR-816L 第一次（20/164,303）和 DIR-825 修复前一次（20/181,699）也保存在 evidence 的子目录。

## 修复的通用 bug（DIR-825 暴露）

1. `_http_remote_disconnect` 之前硬编码 `failed_action == "authenticated_http_request"`；
   DIR-825 的 action 叫 `reach_authenticated_request` → fallback 不会触发。
   已改成只看最后 step `kind == "http_request"` + `error` 含 RemoteDisconnected。
2. `_auto_repair` 的 wait_port 分支之前也硬编码 action 名；改为只看 step kind。
3. 远程 VM rootfs 路径 / 本地 resolve 冲突：Windows 上 `Path('/home/...').resolve()`
   成了 `D:\home\...`，模型误去 `/d/home/...`。现在仅本地存在才 resolve。
4. 新增 ELF machine → qemu 架构自动修复（有单测，DIR-825 本轮未实际用到）。
5. 单元测试从 6 → 9；全量 522 → **525 passed / 4 skipped**。

## 成本观察

- DIR-825 接受：prompt_tokens 126,978 / completion 3,175 / cache_hit 115,584 → **91% prompt cache hit**
- DIR-816L 第二次：prompt 405,673 / completion 6,627 / cache_hit 388,352
- Tenda：prompt 189,149 / completion 4,802 / cache_hit 176,128
- 原始 total token 仍高于 ≤50k 目标，但 cache hit 的计费口径会低很多；
  token target 仍作为后续优化项记录。

## 结论

- **DIR-825 严格版 accepted**，证明 v4 harness 不是 AC68U 单例
- DIR-816L / Tenda 在给定预算内未 accepted；失败点已记录（xmldb 参数 / cfmd nvram）
- 三轮盲测一共发现并修了 4 个通用 bug（action 名硬编码、远程路径 resolve 等）
- 证据：`docs/evidence/2026-12-26-deepseek-analyst-crossfw/`
