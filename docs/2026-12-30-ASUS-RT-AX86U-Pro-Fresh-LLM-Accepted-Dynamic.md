# ASUS RT-AX86U Pro fresh LLM：accepted → dynamic_done（strict profile-less）

日期：2026-12-30。目标：用真实 LLM 在干净 ASUS rootfs 上执行
fact extraction → adapter compose → LLM repair → accepted → dynamic，
并严格区分于此前的 **adapter 复用** strict 验收。

## 结论

第 11 次真实 LLM pipeline 运行成功：

- `stage=dynamic_done`，`status=dynamic_done`；
- `fresh_discovery_performed=true`，proposal 为本轮新生成，没有复用
  `docs/evidence/2026-12-26-asus-e2e/accepted_adapter.json`；
- repair loop 记录 `accepted`，`rounds=2`；
- 1 个 report：`8bcc0` / `sub_8BCC0`，`dynamic_ran=true`；
- `dynamic_unverified=1`、`dynamic_confirmed=0`、`dynamic_crash=0`、
  `dynamic_no_crash=0`、positive=0；
- truth 未提供，因此这不是 recall/precision、漏洞确认或 truth 结论；
- rootfs 的 runtime assets 为空，support/runtime profile、auto hints、
  coverage feedback、init probe、FirmAgent、service identity gate 均关闭。

这是一个**真实 fresh LLM accepted → dynamic_done** 结果；它不等于
“已认证的管理员会话”。accepted adapter 的目标明确是 HTTP 可达性探测
（`reachability, not authenticated access`），最后请求是
`POST /login_v2.cgi`，以 HTTP 200 作为可达性 acceptance；没有伪造登录凭据。

## 严格运行条件

| 项目 | 值 |
| --- | --- |
| 目标 | ASUS RT-AX86U Pro，firmware `3.0.0.6` |
| rootfs | VM 上干净副本 `/home/vboxuser/asus-fresh-llm/rootfs`，来源于 `/home/vboxuser/cross-fw/asus-rt-ax86u-pro/rootfs` |
| binary | `/usr/sbin/httpd`，ARM-32-little-endian（`armel`） |
| reports | 55 个 report 文件夹；运行环境中 `reports` 目录共 56 个一级目录（含自身） |
| model | `deepseek/deepseek-v4.1-flash`，OpenAI-compatible endpoint；专用配置仅保存 `api_key_env=MANGO_AGENT_API_KEY`，不含明文 key |
| 网络 | VM 无外网/DNS；SSH remote forward 将 VM `127.0.0.1:7897` 转发到宿主代理；API key 仅经 SSH stdin 注入进程环境，不落盘、不打印 |
| acceptance | `read_only_acceptance=true`、`truth_supplied=false` |
| support profile | `use_support_profile=false`，运行结果 `support_profile_used=false` |
| runtime profiles | `use_runtime_profiles=false`，`runtime_profiles_used=0` |
| auto hints | `auto_hints_enabled=false`，`hints=[]` |
| coverage feedback | `false` |
| init runtime probe | `false` |
| FirmAgent assist | `false` |
| runtime assistance | `runtime_assisted=false`，`source=accepted_adapter`，assets/env_overrides 均为空 |
| service identity | `service_identity_record=true`，`service_identity_gate=false` |

## 真实 LLM provenance

本次模型调用经配置的代理完成；`repair-ledger.json` 记录 repair 阶段
**1 次调用 / 33,768 tokens**：

- prompt tokens = 32,863；
- completion tokens = 905；
- reasoning tokens = 0；
- repair call elapsed = 8.0s；
- repair loop 在第 2 轮执行后 accepted。

Discovery 的 staged fact extraction 与 adapter compose 也走同一配置的
真实模型客户端；对应证据为 `attempt-11-staged.json`、
`attempt-11-discovery.json`、`attempt-11-proposed-adapter.json`。pipeline
的 `budget` 字段只统计 repair client，不能把它误当作包含 discovery/composer
的总调用数。

Proposal 到 accepted adapter 的修复是模型真实完成的，关键变化：

- proposal 的 `copy_host_file` 使用了无效字段 `src_profiles`；accepted 改为
  `src=/usr/bin/qemu-arm-static`；
- proposal 启动 `/sbin/rc` 并等待 `127.0.0.1`；accepted 增加
  `ensure_dummy_interface br1 192.168.1.1/24`，改为
  `start_process /usr/sbin/httpd`，等待 `192.168.1.1:80`；
- proposal 已经通过发现到的登录表单提出单请求
  `POST /login_v2.cgi`；accepted 保留该请求并把 host 改为 `192.168.1.1`；
- accepted adapter 名称变为 `mango_httpd_bootstrap_reachability_v2`。

### 为什么之前不是成功

`docs/evidence/2026-12-30-asus-fresh-llm/attempt-1..10-*` 保留了失败轨迹，
不是本次结果的一部分。失败依次暴露并修复了真实通用问题：

1. VM 无 DNS 时 `runtime_agent.chat_completion` / `OnlineChatClient` 未使用
   `llm_proxy`；
2. provider WAF 拒绝 Python-urllib 默认 User-Agent；
3. `DiscoveryWorkspace._path` 对 rootfs 内绝对符号链接误判越界；
4. 真实模型 reasoning 耗尽 repair `max_tokens`，且异常被错误汇总成
   `budget_exhausted`；
5. composer 默认 2,000 输出 token 被 reasoning 截断，没有像 fact
   extraction 那样自动扩大预算重试；
6. 模型返回缺少 `name` 或缺少核心步骤的 repair JSON 时，循环立即终止或
   接受“回退”；
7. HTTP 请求触发 ASUS `/` 的进程崩溃时，prompt 未明确区分请求面崩溃与启动
   环境缺失；最终模型学会改走观察到的登录路由；
8. 静态候选只收以 `login` 开头的文件名，漏掉 `Main_Login.asp`；扩大为
   “文件名含 login”后，表单 action `login_v2.cgi` 成为 LLM 可观察证据；
9. 模型把 HTTP path 写成无前导 `/` 的 `login_v2.cgi`，真实 httpd 返回 400；
   在 adapter 校验/执行边界统一根相对路径后，真实 LLM proposal 直接成为
   accepted 候选；
10. 没有静态可用凭据时不伪造认证，composer 改为提出一个基于观察路由的
    可达性请求，并保留认证守卫语义，不通过放宽 acceptance 绕过。

## 动态结果

`records[0]`：

- `folder=8bcc0`，`function=sub_8BCC0`，`status=no_positive`；
- `dynamic_ran=true`，`dynamic_profile=null`；
- verdict：`dynamic_unverified=1`，其余 confirmed/crash/no_crash 均为 0；
- `positive_chains=[]`，`positive_count=0`。

Service identity 记录 `verified=true`：监听 `0.0.0.0:80` 的进程为
`/qemu-arm-static /usr/sbin/httpd`，`/usr/sbin/httpd` 的 SHA-256 为
`6fc4777807a68229712aeb3b128660ea03063de8ab0e0a73f0835aa029ad0e0a`。

这个动态结果与 Round 30 strict 复用-adapter 的
`dynamic_crash=1` 是不同 provenance 的不同结果：前者来自本轮 fresh LLM
discovery/repair 得到的可达性 adapter，后者复用了既有 accepted adapter。
两者都不能在缺少 truth 时转化为漏洞/recall 结论。

## 本轮生产代码改动（Round 40）

- `mango/dynamic/runtime_agent.py`：支持 `llm_proxy`，使用中性
  `User-Agent: Mango-Agent/1.0`；
- `mango/dynamic/online_client.py`：按 POSIX/Windows 选择 curl、传代理、
  透传配置的 `llm_options`；
- `mango/dynamic/discovery_agent.py`：rootfs-aware 符号链接解析、登录页面
  候选含 `login` 文件名、HTTP path 规范化；
- `mango/dynamic/adapter_composer.py`：截断时扩大预算重试；无凭据/运行时
  nonce/captcha 时不虚构认证、只提议单请求可达性探测；
- `mango/dynamic/repair_loop.py`：真实失败时修复状态与错误链；无效 repair
  响应重试并反馈校验错误；核心步骤回退守卫；实际 POST/GET 请求触发服务
  退出的通用诊断提示；httpd 参数回退不再覆盖已有其他 service start；
  继承初始 acceptance；
- `mango/dynamic/adapter_executor.py`：HTTP path 根相对兜底；
- `mango/dynamic/new_firmware_pipeline.py` / `new_firmware_runner.py`：
  失败结果保留 repair trace 便于审计；
- `agent.py`：provider 兼容的 User-Agent / session header；
- 对应单测覆盖 proxy、WSL/POSIX curl、符号链接、登录候选、path 规范化、
  输出截断重试、无效 repair 重试、步骤回退守卫、httpd fallback 守卫。

## 证据与复验

- 成功证据目录：
  `docs/evidence/2026-12-30-asus-fresh-llm/`
  - `attempt-11-summary.json`
  - `attempt-11-result.json`
  - `attempt-11-discovery.json`
  - `attempt-11-staged.json`
  - `attempt-11-proposed-adapter.json`
  - `attempt-11-accepted-adapter.json`
  - `attempt-11-repair.json`
  - `attempt-11-repair-ledger.json`
  - `attempt-11-rootfs-preflight.json`
  - `attempt-11-run.log`
- 复跑脚本：`asus_fresh_pipeline_test.py`（VM 端严格参数）与
  `run_asus_fresh_pipeline.py`（本地 DPAPI 取 key、仅经 SSH stdin 注入）；
- Windows 全量：`Ran 918 tests / OK (skipped=9)`；
- VM 全量：`Ran 918 tests / OK (skipped=3)`；
- 测试日志：
  `docs/evidence/2026-12-30-ten-hour-sprint/windows-full-tests-round40.log`、
  `docs/evidence/2026-12-30-ten-hour-sprint/vm-full-tests-round40.log`。

这是一台固件、一个 report 目录的真实 fresh LLM 端到端验收，不是多固件
泛化、authenticated admin session、truth recall/precision 或漏洞结论。
