# GL.iNet GL-AXT1800 (Slate AX) 4.8.5 Fresh 全量静态与动态扩展验证

日期：2027-01-01

目标：GL.iNet GL-AXT1800（Slate AX）4.8.5，OpenWrt 23.05-SNAPSHOT，`ipq60xx/generic`，`aarch64_cortex-a53_neon-vfpv4`

范围：这是 Slate 7 Pro 之后的**第二个全新未挖掘固件**。本目标没有历史 adapter、hints、reports、evidence 或 accepted adapter；静态扫描、模型复核、adapter 与动态 plan 均从本目标固件重新生成，工具复用仓库通用代码。

## 1. 目标与输入

- 官方下载 API：`https://firmware-api.gl-inet.com/cloud-api/model/info?model=axt1800`
- 下载的正式版包：
  - 文件名：`axt1800-4.8.5_release1-821-1124-1795512978.tar`
  - 大小：66,130,753 bytes
  - SHA-256：`B5F1BB45DFEC83C9C726D914C3CA91A8917A4BE46D4FBDFA9A625E3F477ABC1E`（与官方 API 返回的 sha256 一致）
- 包内 `sysupgrade-glinet_axt1800/`：
  - `CONTROL`：`BOARD=glinet_axt1800`
  - `kernel`：5,294,584 bytes（FDT/内核镜像）
  - `root`：60,827,648 bytes，squashfs（magic `hsqs`）
- 固件版本：`etc/glversion` = `4.8.5`
- 架构：aarch64（`nginx` 为 ELF 64-bit LSB ARM aarch64）
- VM 中的 fresh rootfs：`/home/vboxuser/axt1800-4.8.5/squashfs-root`
- 历史自查：文档 evidence、runs、firmware 目录中均没有 AXT1800 的既有报告、truth 或 accepted adapter。

> 说明：本地 Windows 直接解包 squashfs 时遇到 symlink 创建限制，因此完整的 Lua/LuaQ 扫描和动态运行都在 VM 的完整 squashfs 根文件系统上完成；本地只保留固件镜像、解包 tar、目标 ELF 与证据 JSON。未使用不完整的本地解包目录做扫描。

## 2. Fresh 静态阶段

### 2.1 Web ELF 全 Study

使用本目标二进制和 fresh 配置 `runs/axt1800-20270101/config-axt.json`（移除了目标历史 profile/reference 路径和本地不可用代理）执行 fresh 候选收集与全 Study：

| 目标 | 候选数 | 工具调用 | 结果 | 二进制 SHA-256 |
|---|---:|---:|---|---|
| `uhttpd` | 9 | 240 | 9/9 `no_chain_extracted` | `c400f3b7454a375c81b151cfa623f1bb09974d55d79d8cad3783b1278e9f85bf` |
| `nginx` | 1 | 101 | 1/1 `no_chain_extracted` | `e16d389df5300c8a1a992be685106d4ca9a85038665d008d374fef81229ae04f` |
| `plugins.so` | 5 | 146 | 5/5 `no_chain_extracted` | `88c0d3553bce7d1959fb5a9fa41b45d100faf5a89b6248c221498aa38213c39b` |

合计：**15 个 ELF 候选，487 次工具调用，0 条从普通 HTTP 表单输入抽出的链**。

证据：

- [uhttpd-study-summary.json](evidence/2027-01-01-axt1800-fresh-fullchain/static/uhttpd-study-summary.json)
- [nginx-study-summary.json](evidence/2027-01-01-axt1800-fresh-fullchain/static/nginx-study-summary.json)
- [plugins-study-summary.json](evidence/2027-01-01-axt1800-fresh-fullchain/static/plugins-study-summary.json)

`plugins.so` 的 fresh 候选为 `get_repository_status`、`install_package`、`get_config`、`get_package_info`、`remove_package`，与 Slate 7 Pro 的候选同名，但这是本目标二进制重新 Study 的结果，不是复用 Slate 报告。`no_chain_extracted` 不等于无漏洞，也不代表 `CVE-2025-2851` 已被排除。

### 2.2 Lua 源扫描

对 131 个 `*.lua` 源文件执行 fresh 源扫描：

- `files_seen = 131`
- `candidate_count = 0`
- 路由映射 0

证据：[lua-scan.json](evidence/2027-01-01-axt1800-fresh-fullchain/static/lua-scan.json)。

本目标的静态 Lua 面主要在 LuaQ 字节码 RPC 插件中，而不是可读的 LuCI controller 源文件。

### 2.3 LuaQ/OUI RPC 插件扫描

使用本目标新增的通用扫描器（`mango/analysis/luaq_plugin_scan.py`，最近提交 `b3f4d39` 已加入）：

- `files_seen = 32` 个 LuaQ RPC 插件
- `candidate_count = 105` 个 sink 集群候选
- `high_confidence = 72`（启发式）
- 候选 **R066**：`ui.update_langs`
  - `sinks`: `os.execute`、`ngx.pipe.spawn`
  - `fields`: `hour`、`min`、`week`、`enable`、`gl_timer`、`langs`、`timer`、`list`、`gl_langs`、`dir` 等
  - `method_score = 1.75`（`update_langs` 与 `langs` 的 token 重叠，启发式归因）

证据：[luaq-scan.json](evidence/2027-01-01-axt1800-fresh-fullchain/static/luaq-scan.json)。

前端与辅助脚本的 schema 证据来自本目标 rootfs：

- `www/views/gl-sdk4-ui-home.common.js.gz` 调用 `ui.update_langs`，参数为 `{enable, list, hour, min, week}`；
- `usr/bin/gl_timer_control_langs` 以 `{enable, list, week:[...], hour:"$3", min:"$4"}` 调用同一个 RPC；
- `etc/init.d/gl_timer` 的 `convert_langs_to_crond` 把 `gl_timer.langs.hour/min/week` 拼进 `/tmp/gl_crontabs/crontabs.d/langs`（未转义）。

见 [frontend-schema-extract.json](evidence/2027-01-01-axt1800-fresh-fullchain/static/frontend-schema-extract.json)。

## 3. 模型静态补证据

对 R066 和三个 top 扫描候选（R001 `upgrade.get_cellular_upgrade_status`、R003 `qos.add_device_group`、R012 `firewall.set_port_forward`）做定向静态复核；输入只含静态候选、前端/辅助脚本 schema，不含 CVE 与动态结果。

结果：模型保留 **R066 `ui.update_langs`**，并明确列出证据缺口：

- 仍需确认 RPC 认证/ACL 和 `update_langs` 到 helper/命令执行的严格 taint；
- 仍需验证 `hour/min/week/list` 在 crontab/shell 使用前的校验与引用；
- 前端/helper 形状一致不证明参数一定进入 sink。

模型 drop 了 R001（状态 getter，无连贯参数到命令路径）、R003（无命令字面量/taint 证据）、R012（字段与端口转发无关）。

本轮模型调用：1 次，1,355 tokens，`finish_reason=stop`，无截断重试。

证据：

- [model-targeted-review.json](evidence/2027-01-01-axt1800-fresh-fullchain/model/model-targeted-review.json)
- [model-targeted-ledger.json](evidence/2027-01-01-axt1800-fresh-fullchain/model/model-targeted-ledger.json)

## 4. 静态后 CVE 复核

在 R066 静态候选、前端/helper schema 与模型复核之后，查询本地 NVD：

- `CVE-2026-19980`：GL.iNet 多型号（包含 **AXT1800**）最高 `4.8.x` 的 `ui.update_langs`，对 `hour/min/week` 操作可导致 code injection。
- 目标固件 AXT1800 `4.8.5` 在 `up to 4.8.x` 范围内。
- 复核顺序：fresh 静态提取 → 模型静态复核 → 本地 NVD 查询 → fresh 动态验证；CVE 未用于驱动候选或 payload。

证据：[cve-2026-19980-lookup.json](evidence/2027-01-01-axt1800-fresh-fullchain/cve/cve-2026-19980-lookup.json)。

## 5. Fresh 动态闭环

### 5.1 Fresh adapter

本目标重新构造 adapter（没有复制 Slate 或历史 accepted adapter）：

[fresh-adapter.json](evidence/2027-01-01-axt1800-fresh-fullchain/dynamic/fresh-adapter.json)

- 从 AXT1800 自身 rootfs 执行 `/etc/uci-defaults/80_nginx-oui`，生成 OUI nginx 配置；
- 启动 `ubusd`、`rpcd`、`fcgiwrap`、`gl-ngx-session`、`nginx`、`crond`；
- 通过调用方环境变量注入临时 lab crypt hash 到动态 rootfs 的 `/etc/shadow`；密码/哈希不写入 adapter、plan、报告或提交；
- acceptance：GET `/` 含 `Admin Panel`、POST `/rpc` challenge 含 `alg`、最后 HTTP 200。

### 5.2 RPC plan 与结果

动态 plan：[rpc-plan.json](evidence/2027-01-01-axt1800-fresh-fullchain/dynamic/rpc-plan.json)

结果：[rpc-dynamic-result.json](evidence/2027-01-01-axt1800-fresh-fullchain/dynamic/rpc-dynamic-result.json)

- `adapter_status = accepted`
- `service_identity.verified = true`：80 端口监听 PIDs 的 `/proc/<pid>/root` 均指向本次 fresh rootfs
- 认证：`algorithm=1`、`nonce_present=true`、`sid_present=true`、`sid_length=32`、HTTP 200
- R066 baseline：
  - `{"list":["en"],"enable":true,"week":[0,1,2,3,4,5,6],"hour":"03","min":"15"}`
  - HTTP 200，`result=[]`，marker 不存在
- R066 probe：`newline_hour_tab_week_crontab_injection`
  - `week = ["touch\t/tmp/axt_rpc_marker_2027\t#"]`
  - `hour = "03\n0-59 0-23 1-31"`，`min = "15"`
  - HTTP 200，`result=[]`
  - `/tmp/gl_crontabs/crontabs.d/langs` 生成注入行：
    ```text
    15 03
    0-59 0-23 1-31 * * touch	/tmp/axt_rpc_marker_2027	# gl_timer_control_langs ...
    ```
  - `crond` 执行后 marker 出现：
    - `marker.observed = true`
    - `waited_s = 18.05`
    - `verdict = dynamic_confirmed`

`ui.update_langs` 的默认 RPC 校验接受 `%s`（含换行、制表符），该值写入 UCI `gl_timer.langs.hour/min/week`，`gl_timer` 未转义生成 crontab，最终由 `crond` 执行用户注入命令。

## 6. 覆盖率、未验证项与限制

| 项目 | 状态 | 说明 |
|---|---|---|
| R066 `ui.update_langs` | **dynamic_confirmed** | fresh adapter + RPC runner 正向证据，18.05 秒执行 marker |
| 其余 104 个 LuaQ 候选 | 未进入本轮动态 queue | 72 个 high 仍是启发式静态候选；不等于动态证伪 |
| R001/R003/R012（模型定向复核 drop） | 静态 drop | 未动态验证；理由见模型复核 |
| 15 个 Web ELF 候选 | 静态 `no_chain_extracted` | 不等于无漏洞 |
| 131 个 Lua 源文件 | 0 个候选、0 路由 | 本目标 Lua 逻辑主要在 LuaQ RPC 插件 |
| 完整 OpenWrt rc.d 启动链 | 未用于本次动态 | 使用 fresh adapter 显式启动实际管理面；服务选择/端口冲突仍是通用工具缺口 |
| 本地 Windows squashfs 解包 | 未用于静态扫描 | symlink 限制导致不完整；完整 rootfs 在 VM 上扫描 |

## 7. 与 Slate 7 Pro 的关系

- Slate 7 Pro 4.8.6（BE10000）与 AXT1800 4.8.5 是两个不同的全新固件/rootfs/二进制；
- 两者均通过同一套通用 LuaQ/RPC 扫描器与 GL-RPC 动态执行器得到 `ui.update_langs` 正向证据；
- AXT1800 的 ELF Study 报告、RPC 候选 R066、adapter、plan、动态结果和证据都在本目标目录独立生成，未复用 Slate 的任何 reports/hints/adapter；
- 工具代码复用属于通用工具复用，不是目标证据复用。

## 8. 结论

第二个未挖掘固件 AXT1800 4.8.5 已完成 fresh 全量静态与动态扩展闭环：

1. 15 个 Web ELF 候选全部完成 fresh Study（0 条链）；
2. 131 个 Lua 源文件与 32 个 LuaQ RPC 插件均完成 fresh 静态扫描；
3. 模型静态复核保留 R066，并记录证据缺口；
4. 本地 NVD 复核命中 CVE-2026-19980（AXT1800 / 4.8.5 在受影响范围）；
5. fresh adapter + RPC runner 对 R066 取得 `dynamic_confirmed`，marker 在 18.05 秒执行；
6. 未验证的其余静态候选、`no_chain_extracted` 和完整启动链限制已明确列出。
