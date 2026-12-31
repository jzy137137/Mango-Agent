# Linksys `jnap` C 源-汇 0-chain 候选分析

日期：2026-12-31
目标：MBE7000 1.0.14.216607 / MX6200 1.0.14.216738 的 `usr/sbin/jnap`
来源：`runs/linksys-*-20261231/full-static/candidates/*/report.json` 与 `state.json` 的伪代码。

## 1. 候选与结果

| 目标 | 函数 | 地址 | 静态 Study | 伪代码角色 |
|---|---|---|---|---|
| MBE7000 | `sub_11B3C` | `0x11b3c` | unresolved，0 chains | **JNAP CGI 主入口**（`void __noreturn`） |
| MBE7000 | `sub_12C40` | `0x12c40` | unresolved，0 chains | **管理员认证/`cryptpw` 辅助例程** |
| MX6200 | `sub_11A90` | `0x11a90` | unresolved，0 chains | **JNAP CGI 主入口**（`void __noreturn`） |
| MX6200 | `sub_12B94` | `0x12b94` | unresolved，0 chains | **管理员认证/`cryptpw` 辅助例程** |

## 2. 主入口证据（`sub_11B3C` / `sub_11A90`）

两者完整伪代码均约 7066 字符，均以 `void __noreturn` 声明，关键调用/行为包括：

- `fopen`（日志/配置文件）、`getenv`（13 次）、`HDK_LUA_LoadModulesEx`、`HDK_LUA_GetModuleContexts`、`HDK_SRV_HandleRequestEx3`、`IPA_Initialize` / `IPA_Uninitialize`、`UTCTX_*`；
- 它本身是 CGI 的 `main` 启动流程，不注册为某个 `/JNAP/<action>` handler；
- `getenv`/`strcpy`/`strcat` 处理的是进程环境与启动参数；在正常 HTTP 请求路径中，请求数据由 `HDK_SRV_HandleRequestEx3` 交给 Lua/JNAP 模块处理，不直接进入这些字符串拷贝；
- 伪代码中唯一的 `system` 调用是服务端收尾等待循环的一部分（反编译未显示参数）；没有证据表明它取自 HTTP 请求；
- 因此该函数没有可映射的 HTTP source，Study 给出 0 chains 与“非 handler 入口”一致，并不代表漏掉了一个可直接从请求触发的漏洞。

## 3. 管理员认证辅助例程证据（`sub_12C40` / `sub_12B94`）

两者均接收 `(a1, a2, a3)`，内部使用 `UTCTX_CheckLock` / `UTCTX_InitStrict` / `UTCTX_Get` / `UTCTX_GetEvent` / `UTCTX_Set`，读取/更新管理员密码认证状态；包含：

- `fork` / `dup2` / `exit` 等进程操作；
- 固定路径 `/usr/bin/cryptpw` 的 `execv` 调用；
- 认证失败/延迟/账户锁相关的 UTCTX 状态更新；
- 日志回调 `dword_251D8`（`snprintf` 写入日志，不执行 shell）。

`execv` 的目标是固定 `/usr/bin/cryptpw`，不是由 HTTP 请求拼接的命令；该函数不是 HTTP handler，也没有从 `websGetVar` 等请求 source 到 `execv` 的链。0-chain 结果符合其“管理员认证辅助函数”的角色。

## 4. `lighttpd` 候选

`proc_open`（`0x24748`）已被 Study 以 `taint-not-in-format` 降级；`open_logfile_or_pipe`（`0x27040`）为 unresolved，但其调用来自 lighttpd 配置/日志/管道路径，未见请求参数进入 `execl` 形式参数；已保留为 unresolved，不作为漏洞结论。

## 5. 结论与工具建议

- `jnap` C 候选的 0 chains 主要因为候选是 **CGI 主入口 / 认证辅助例程**，而不是 JNAP action handler；静态扫描器从“危险符号引用”生成候选时没有先做 handler 路由过滤。
- 本轮未从这 4 个函数找到可由 HTTP 请求直接触发的 C 漏洞；这解释了静态“2 个 candidate / 0 keep / 0 queue”的结果。
- 后续工具增强可考虑：对 `__noreturn` CGI main、认证辅助函数、固定路径 `execv` 模式做角色标注或降级，避免把主入口中的 `getenv`/`strcpy`/`system` 误当作可路由的请求 sink；在动态阶段也无需把这类函数放入 handler queue。
