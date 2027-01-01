# GL.iNet Slate 7 Pro 4.8.6 Fresh 全量静态与动态闭环验证

日期：2027-01-01

目标：GL.iNet Slate 7 Pro（GL-BE10000）4.8.6，OpenWrt 21.02-SNAPSHOT，MT7987 / AArch64 Cortex-A53

范围：本目标没有复用历史 adapter、hints、reports、evidence 或 accepted adapter；静态候选、运行时环境、动态请求均由本目标固件重新产生。

> 口径：这是一次 **fresh 流程验证**，证明了从静态候选到 RPC 动态正向证据的完整链路，不等于穷尽全部二进制漏洞，也不等于“全部 91 个高启发式候选都已被动态证伪”。本报告明确区分已确认、未抽出链、未动态验证和静态不可达的部分。

## 1. 总览

| 阶段 | 对象 | 结果 |
|---|---|---|
| Fresh 静态 ELF Study | `uhttpd` | 9/9 `no_chain_extracted`，239 次工具调用 |
| Fresh 静态 ELF Study | `nginx` | 1/1 `no_chain_extracted`，101 次工具调用 |
| Fresh 静态 ELF Study | `oui-httpd/rpc/plugins.so` | 5/5 `no_chain_extracted`，146 次工具调用 |
| Fresh Lua 源扫描 | 176 个 `.lua` | 41 个 sink 候选，105 条 LuCI 路由映射；但本镜像没有 LuCI dispatcher |
| Fresh LuaQ/RPC 扫描 | 36 个 LuaQ RPC 插件 | 126 个 sink 集群候选，91 个启发式 high |
| 模型静态 triage | 126 个候选 → 4 个候选复核 | 宽口径复核保留 R059/R086/R087；补前端/辅助脚本 schema 后保留 **R082 `ui.update_langs`**，drop 其余 3 个 |
| 静态后 CVE 复核 | 本地 NVD | R082 命中 **CVE-2026-19980**（`ui.update_langs` 的 `hour/min/week` code injection，最高 4.8.x，包含 BE10000） |
| Fresh 动态闭环 | R082 `ui.update_langs` | baseline HTTP 200 无 marker；注入后 cron 行执行，marker 在 **47.14 秒**后出现 → `dynamic_confirmed` |
| 全量测试 | 仓库测试 | **1009 tests OK（skipped=10）** |

关键证据目录：[2027-01-01-slate7pro-fresh-fullchain](evidence/2027-01-01-slate7pro-fresh-fullchain/)。

## 2. 目标与 fresh 输入

- 静态 rootfs：`firmware/slate7pro-static/squashfs-root`
- 固件升级包：`firmware/slate7pro-4.8.6/sysupgrade-glinet_gl-be10000`
- 固件版本：`etc/glversion` = `4.8.6`
- OpenWrt：`DISTRIB_TARGET='mediatek/mt7987'`，`DISTRIB_ARCH='aarch64_cortex-a53'`
- 目标二进制 SHA-256：
  - `uhttpd`：`183dd5a02adec7fb6468c69668334340af5a0ec3e1ba55e79a5adf800e215cd3`
  - `nginx`：`67bec64ae1535e853d5c0e7c297849c9bfd2bb4c8122d955a846a72c5510ccdd`
  - `plugins.so`：`db03e939c1c678ad1ee5e2723b4e80b81f5683007d7f642b33931448fde0b060`
- 管理面不是 LuCI/uhttpd：`nginx 80/443 → /rpc Lua oui-rpc.lua → /cgi-bin/glc 或 LuaQ RPC 插件`。

没有使用历史 truth、历史 evidence、历史 reports 或历史 accepted adapter。模型调用使用的配置文件只用于模型 API 连接，不包含目标历史线索；本目标的静态扫描结果没有传回历史结果。

## 3. Fresh 静态阶段

### 3.1 ELF：Web 二进制全 Study

对三个 Web 相关 ELF 分别执行 fresh 候选收集和全 Study，输入只有本目标 binary、rootfs 和通用配置。结果如下：

| 目标 | 候选数 | 工具调用 | 结果 | 摘要证据 |
|---|---:|---:|---|---|
| `uhttpd` | 9 | 239 | 9/9 `no_chain_extracted` | [uhttpd-study-summary.json](evidence/2027-01-01-slate7pro-fresh-fullchain/static/uhttpd-study-summary.json) |
| `nginx` | 1 | 101 | 1/1 `no_chain_extracted` | [nginx-study-summary.json](evidence/2027-01-01-slate7pro-fresh-fullchain/static/nginx-study-summary.json) |
| `plugins.so` | 5 | 146 | 5/5 `no_chain_extracted` | [plugins-study-summary.json](evidence/2027-01-01-slate7pro-fresh-fullchain/static/plugins-study-summary.json) |

`plugins.so` 的 fresh 静态候选为 `get_repository_status`、`install_package`、`get_config`、`get_package_info`、`remove_package`；虽然有 `system`/`popen` 类引用，但 Study 没有从普通 HTTP 表单输入抽出完整链，dynamic queue 为 0。因此没有在动态阶段复用历史 GL.iNet adapter 或历史 CVE 线索。

**结论边界**：`no_chain_extracted` 只表示当前 Study 的输入模型和工具调用预算下没有抽出链，不等于这些函数不存在漏洞。`CVE-2025-2851`（`plugins.so` RPC handler buffer overflow）没有被本机动态复现，不能据此声称已排除。

### 3.2 Lua 源扫描：覆盖补齐与不可达路径

本轮前 `lua_script_scan` 只识别 `input.*`/`request.*` 风格字段，对 Slate 7 Pro 的 LuCI/MTK Lua 代码报 0 个候选。补齐以下输入识别后：

- `http.formvalue` / `luci.http.formvalue`
- `ngx.req.get_uri_args` / `get_post_args` / `ngx.var`
- LuCI `entry({...}, call("func"))` 路由映射

结果：[lua-scan.json](evidence/2027-01-01-slate7pro-fresh-fullchain/static/lua-scan.json)

- `files_seen = 176`
- `candidate_count = 41`
- `routes = 3` 个文件、105 条路由映射
- 强候选集中在 `usr/lib/lua/luci/controller/mtkwifi.lua`：
  - `submit_dpp_uri`：`http.formvalue("uri") → os.execute("wappctrl ...")`
  - `get_channel_list_not_support_region`：`http.formvalue("country_code") → os.execute("mwctl ...")`

**可达性复核**：本固件的 `www/cgi-bin/` 只有 `glc`，没有 LuCI dispatcher/SGI；`etc/nginx/conf.d/gl.conf` 的 `/cgi-bin/` 直接 fastcgi 到 `/www`。因此 `/cgi-bin/luci/...` 路由在本镜像中没有实际执行器。它们保留为静态候选/不可达项，不进入本轮动态 queue；这不是说源文件中的 `os.execute` 不存在，而是该路由在当前 nginx 入口下没有可达的 CGI 文件。

### 3.3 LuaQ/OUI RPC 插件：本轮新增的静态覆盖

`usr/lib/oui-httpd/rpc/` 中多数 RPC 插件是带厂商头 `\x1bLuaQ` 的 Lua 字节码，原有 `*.lua` 源扫描器和 ELF/IDA 流程都看不到。新增通用扫描器 `mango/analysis/luaq_plugin_scan.py`，不针对 Slate 7 Pro 硬编码：

- 识别 LuaQ 头并取出嵌入源路径（如 `./files/rpc/ui.lua`）；
- 从模块常量区提取候选 RPC 方法名；
- 按命令 sink token（`execute`/`popen`/`spawn`/`system`）聚成 sink 集群；
- 收集集群附近的参数形状常量，并按 token 重叠度对方法名做启发式排序；
- 输出显式标注 `method_confidence: heuristic` 的候选与 `gl-rpc` transport 描述。

结果：[luaq-scan.json](evidence/2027-01-01-slate7pro-fresh-fullchain/static/luaq-scan.json)

- `files_seen = 36` 个 LuaQ RPC 插件
- `candidate_count = 126` 个 sink 集群候选
- `high_confidence = 91`（启发式）
- 候选 **R082**：`ui.update_langs`
  - `sinks`: `os.execute`、`ngx.pipe.spawn`
  - 邻近字段：`hour`、`min`、`week`、`enable`、`gl_timer`、`langs`、`timer`、`list`、`gl_langs`、`dir`
  - `method_score`: 1.75（`update_langs` 与 `langs` 等字段 token 重叠，启发式归因）

此外，前端 chunk `views/gl-sdk4-ui-home.common.js.gz` 与固件辅助脚本 `usr/bin/gl_timer_control_langs` 给出实际的 `ui.update_langs` 请求形状：

```text
{enable, list, hour, min, week}
```

其中 `hour`/`min` 是字符串，`week` 是数组；`etc/init.d/gl_timer` 的 `convert_langs_to_crond` 再把 `gl_timer.langs.hour/min/week` 拼成 crontab 行。这组静态证据把 R082 从“启发式候选”推进到可构造动态 plan：见 [frontend-schema-extract.json](evidence/2027-01-01-slate7pro-fresh-fullchain/static/frontend-schema-extract.json)。

**静态限制**：LuaQ 扫描器是启发式集群/常量提取，不解析完整 Lua 字节码控制流，也不做严格 taint；91 个 high 仍是待复核集合，不能当作 91 个漏洞。

## 4. 模型静态补证据与 API 框架修复

### 4.1 宽口径复核（126 个候选）

使用 `OnlineChatClient` 将去除了 CVE 标签和动态结果的 126 个候选交给模型做静态 triage，要求最多保留 3 个并说明证据缺口。

实际运行暴露并触发了模型 API 的两个真实缺口：

1. 首次请求输出被截断（`finish_reason=length`），最大输出 2200 token 不足；
2. 重试时第二次也返回 `length`；最终把最大输出提高到 4400 token 后成功，共 2 次调用、22,280 tokens。

证据：[model-static-review2.json](evidence/2027-01-01-slate7pro-fresh-fullchain/model/model-static-review2.json)、[model-static-ledger2.json](evidence/2027-01-01-slate7pro-fresh-fullchain/model/model-static-ledger2.json)。

宽口径模型保留了 R059（`firewall.add_port_forward`）、R086（`vpn-client.start_random_client`）、R087（`vpn-client.add_tunnel`）。

### 4.2 结合前端/辅助脚本 schema 的定向复核

把前端的真实请求字段和辅助脚本 schema 一起提供给模型后（仍不带 CVE 和动态结果），模型明确：

- **保留 R082 `ui.update_langs`**：`hour/min/week` 与辅助 payload、crontab 生成逻辑一致，且存在 timer restart 命令 sink；
- 丢弃 R059/R086/R087：对应 UI payload 中没有 `cmd`/`curl_cmd` 字段，或无法从表单字段连贯到达 sink；
- 同时列出 R082 的静态证据缺口：仍缺严格 taint 路径、输入校验/引用方式，以及 `list/langs/dir` 是否参与命令构造的证明。

证据：[model-targeted-review2.json](evidence/2027-01-01-slate7pro-fresh-fullchain/model/model-targeted-review2.json)、[model-targeted-ledger2.json](evidence/2027-01-01-slate7pro-fresh-fullchain/model/model-targeted-ledger2.json)。

注意：模型宽口径选择的 3 个候选并没有被本轮动态验证；定向复核将它们 drop 后，动态 queue 收敛到模型与静态 schema 证据共同支持的 R082。这是证据驱动收敛，不是用模型替代动态验证。

### 4.3 已在测试中修复的模型 API 框架缺口

`mango/dynamic/online_client.py` 本轮新增：

1. **empty/truncation 重试**：对 `finish_reason=length` 和空 `content` 自动重试；截断时按当前有效输出预算翻倍，受 `llm_max_output_tokens` 上限约束。
2. **token 预算**：调用前按消息与选项字节数估算 prompt token（并参考上一次实际 `prompt_tokens`），先扣除 prompt 估算，再把 `max_tokens` 限制在剩余预算内；预算不足时在发起请求前抛 `OnlineBudgetExceeded`。
3. **诊断 ledger**：每次调用尝试记录 `attempt`、`max_tokens_requested/used`、`prompt_tokens_estimate`、`outcome`（`ok`/`truncated`/`empty`/`transport_error`）、`finish_reason`、usage 与错误；持久化到 ledger，并支持跨客户端恢复。

本轮测试中出现过的反例：在预算修复前，一次 20,000 token 预算的宽口径请求因 prompt 本身约 18,090 token，重试后累计消耗 38,090 token，超出预算。修复后，同一类 prompt 会在调用前被拒绝；成功运行的宽口径请求控制在 30,000 预算内（22,280 tokens），定向复核为 1,314 tokens。对应测试覆盖见 `tests/test_online_client.py`。

## 5. 静态后 CVE 复核

只在 R082 已有静态候选、前端 schema 和辅助脚本证据之后，才查询本地 NVD：

- 查询：`CVE-2026-19980`
- 描述：GL.iNet 多型号（含 **BE10000**）最高 `4.8.x` 的 `ui.update_langs`，对 `hour/min/week` 参数操作可导致 code injection。
- 目标固件：`4.8.6`（在 `up to 4.8.x` 范围内），目标升级包为 `gl-be10000`。
- 复核时间顺序：静态候选提取 → 模型静态补证据 → 本地 NVD 查询 → 动态验证；CVE 没有用于驱动候选提取或 payload 构造。

证据：[cve-2026-19980-lookup.json](evidence/2027-01-01-slate7pro-fresh-fullchain/cve/cve-2026-19980-lookup.json)。

## 6. Fresh 动态闭环

### 6.1 Fresh adapter 与运行时

本目标重新构造了 adapter（未读取或复制历史 accepted adapter）：

[fresh-adapter.json](evidence/2027-01-01-slate7pro-fresh-fullchain/dynamic/fresh-adapter.json)

动作顺序：

1. 创建 nginx、ubus、rpcd、fcgiwrap、gl-ngx-session、crond 所需运行时目录；
2. 写入 `/tmp/resolv.conf` 与空 `/tmp/gl_crontabs/root`；
3. 执行固件自带的 `/etc/uci-defaults/80_nginx-oui`，把默认 nginx 配置替换为包含 `conf.d/gl.conf` 的 OUI 配置；
4. 通过调用方环境变量注入临时测试密码的 crypt hash 到动态 rootfs 的 `/etc/shadow`（密码/哈希不写入 adapter、plan、报告或提交）；
5. 启动 `ubusd`、`rpcd`、`fcgiwrap`、`gl-ngx-session`、`nginx`、`crond`；
6. 用 GET `/` 与 POST `/rpc` challenge 作为 acceptance，要求响应包含 `Admin Panel` 与 `alg`，最后状态 200。

运行时工具修复：

- `runtime_env.ensure_device_mounts` 默认绑定 `/dev/console`，修复 `gl-ngx-session.init()` 因打不开 console 而退出的问题；新增 `release_device_mounts` 并在 runner cleanup 中释放。
- `AdapterExecutor` 在没有 rootfs 内 `qemu-*-static` 时允许回退到宿主 binfmt chroot（VM 已注册 qemu-aarch64）；这样 AArch64 rootfs 不必复制 qemu 二进制即可执行 adapter。
- `rpc_runner` 启动前清理目标端口旧监听，并在 adapter accepted 后校验监听进程的 `/proc/<pid>/root` 是否指向当前 rootfs，避免旧 rootfs 的 nginx 让 `wait_port` 误判。

### 6.2 RPC 动态执行器与 plan

新增 `mango/dynamic/rpc_runner.py`，针对 GL 风格 JSON-RPC 管理面实现通用动态层：

- challenge → `alg/salt/nonce` → crypt password hash → SHA-256 digest → login → `sid`；
- 执行 `call [sid, object, method, args]`；
- baseline 与 probe 分开记录；
- marker 文件轮询、observe 文件内容、HTTP/RPC error 记录；
- 只从环境变量读取测试密码，结果中不记录密码、哈希或 sid 明文。

动态 plan：[rpc-plan.json](evidence/2027-01-01-slate7pro-fresh-fullchain/dynamic/rpc-plan.json)。

### 6.3 结果

结果：[rpc-dynamic-result.json](evidence/2027-01-01-slate7pro-fresh-fullchain/dynamic/rpc-dynamic-result.json)

- `adapter_status = accepted`
- acceptance 三项检查全部通过
- `service_identity.verified = true`：监听 PIDs 的 `/proc/<pid>/root` 均为当前 fresh rootfs
- 认证：`algorithm=1`、`nonce_present=true`、`sid_present=true`、`sid_length=32`、HTTP 200
- R082 baseline：
  - args：`{"list":["en"],"enable":true,"week":[0,1,2,3,4,5,6],"hour":"03","min":"15"}`
  - HTTP 200，RPC `result=[]`
  - marker 不存在
- R082 probe：`newline_hour_tab_week_crontab_injection`
  - args：
    ```json
    {
      "list": ["en"],
      "enable": true,
      "week": ["touch\t/tmp/slate_rpc_marker_2027\t#"],
      "hour": "03\n0-59 0-23 1-31",
      "min": "15"
    }
    ```
  - HTTP 200，RPC `result=[]`
  - `etc/init.d/gl_timer` 生成的 `/tmp/gl_crontabs/crontabs.d/langs` 包含：
    ```text
    15 03
    0-59 0-23 1-31 * * touch	/tmp/slate_rpc_marker_2027	# gl_timer_control_langs ...
    ```
  - `crond` 下一次 tick 执行该行，`/tmp/slate_rpc_marker_2027` 被创建：
    - `marker.observed = true`
    - `waited_s = 47.14`
    - `verdict = dynamic_confirmed`

`ui.update_langs` 的 RPC 参数默认校验允许 `%s`，其中包含换行和制表符；`update_langs` 将这些值写入 UCI `gl_timer.langs.hour/min/week`，`gl_timer` 未转义地生成 crontab 行，最终由 `crond` 执行用户注入的命令。该路径与 R082 静态字段、前端 schema、辅助脚本以及 CVE-2026-19980 描述一致。

手工原始复现记录：[ui-injection-evidence.txt](evidence/2027-01-01-slate7pro-fresh-fullchain/dynamic/ui-injection-evidence.txt)（仅作交叉核对；正式动态证据为上面的 `rpc-dynamic-result.json`，由 fresh adapter + rpc_runner 产生）。

## 7. 未完成/未验证与失败归因

| 项目 | 状态 | 说明 |
|---|---|---|
| R082 `ui.update_langs` | **dynamic_confirmed** | 工具链正向证据，cron 注入执行 marker |
| 其余 90 个 LuaQ high 启发式候选 | 未进入本轮动态 queue | 静态方法归因仍为启发式；模型宽口径 top 3 在补齐前端 schema 后被 drop；本轮不等同于动态证伪 |
| `uhttpd` / `nginx` / `plugins.so` 15 个 ELF 候选 | 静态 `no_chain_extracted` | 不等于无漏洞；`CVE-2025-2851` 未动态复现 |
| 41 个 LuCI Lua 候选 | 静态不可达 | 本镜像 `www/cgi-bin` 只有 `glc`，没有 LuCI dispatcher；未进入动态 queue |
| 完整 OpenWrt rc.d 启动链 | 未用于本次动态 | 全启动会拉起大量 GL 服务，且 `S50uhttpd` 先占 80/443 导致 `S80nginx` bind 失败；本次用 fresh adapter 显式启动实际管理面。通用服务选择/端口冲突策略仍是工具后续缺口 |
| 模型 API 本地代理 | 本轮一度不可用 | 代理端口无监听导致 curl rc=7；后续模型调用直连成功，未改变候选与证据内容 |
| 模型宽口径 top3（R059/R086/R087） | 静态 drop | 定向复核依据前端真实字段判定静态证据不连贯，未做动态测试 |

## 8. 本轮代码与测试

新增/修改：

- `mango/analysis/luaq_plugin_scan.py`：LuaQ/OUI RPC 启发式候选扫描器
- `mango/tools/multi_scanner.py`：可选 `luaq` 扫描类及 `luaq-rpc` 输出
- `mango/dynamic/rpc_runner.py`：GL-RPC challenge/login/plan 动态执行与证据记录
- `mango/dynamic/adapter_executor.py`：无 qemu 二进制时的 binfmt chroot 回退
- `mango/dynamic/runtime_env.py`：默认挂载 `/dev/console`、释放设备挂载
- `mango/dynamic/new_firmware_runner.py`：cleanup 时释放设备挂载
- `mango/dynamic/online_client.py`：空响应/截断重试、prompt+completion token 预算、诊断 ledger
- 对应新增/更新测试：`test_luaq_plugin_scan.py`、`test_rpc_runner.py`、`test_multi_scanner.py`、`test_adapter_executor.py`、`test_adapter_cwd.py`、`test_runtime_env.py`、`test_online_client.py`

全量测试：`Ran 1009 tests in 54.017s`，`OK (skipped=10)`。

## 9. 结论

Slate 7 Pro 4.8.6 的 fresh 流程已经跑通：

1. 15 个 Web ELF 候选全部纳入 fresh Study（均未抽出链）；
2. 176 个 Lua 源文件与 36 个 LuaQ RPC 插件均进入静态扫描；
3. 模型静态复核在补齐前端/辅助脚本 schema 后保留 R082，并记录证据缺口；
4. 本地 NVD 复核命中 CVE-2026-19980（4.8.6 / BE10000 在受影响范围内）；
5. fresh adapter + RPC runner 对 R082 取得正向动态证据：`dynamic_confirmed`，marker 在 47.14 秒执行；
6. 期间修复了 LuaQ 扫描、AArch64 binfmt adapter、`/dev/console` 运行时、旧端口监听误判和模型 API 重试/预算/诊断缺口，并补齐回归测试。

这不是“Slate 7 Pro 全部漏洞已挖完”的声明；未验证候选、静态不可达路径和全启动链服务选择缺口已在上表明确列出。

第二个未挖掘固件的 fresh 扩展验证见：[GL-AXT1800 (Slate AX) 4.8.5 Fresh 全量静态与动态扩展验证](2027-01-01-AXT1800-Fresh-Fullchain-Validation.md)。
