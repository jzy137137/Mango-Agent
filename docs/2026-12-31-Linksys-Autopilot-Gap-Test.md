# Linksys MBE7000 / MX6200 1.0.14：autopilot 新固件缺口测试

日期：2026-12-31  
目标：用 Linksys MBE7000 1.0.14.216607（同 CVE 也影响 MX6200 1.0.14.216738）测试当前
`agent.py autopilot` 对 **JNAP/Lua + lighttpd** 架构的支持，记录新缺口并补齐可通用的小缺口。  
结论：**本地 NVD 回退和 Lua 静态扫描已补上；但 autopilot 仍未打通 JNAP 的映射、probe 和最小运行时，
本次没有产生新的动态判定。**

> 后续已补齐 JNAP 映射、Lua Study、JNAP probe/runner 和 Linksys runtime profile，并完成
> **API 自动发现 adapter 的端到端验证**；最新结果见
> [Linksys JNAP autopilot 闭环报告](2026-12-31-Linksys-JNAP-Autopilot-Pass.md)。

## 1. 目标与资产

| 项目 | 值 |
|---|---|
| 固件 | `FW_MBE7000_1.0.14.216607_prod.signed.img` |
| rootfs | `D:\chatgpt\cross-fw\linksys-mbe7000\rootfs` |
| 目标二进制 | `usr/sbin/jnap`，SHA-256 `bd5ad83e093004df24ba84e07dc799aea44a75796a73a985f9e915e5bbed862f` |
| Web 服务 | `usr/sbin/lighttpd`（ARM32；最小运行时由人工启动） |
| CVE | `CVE-2026-155219`：Linksys LN1400 / MBE7000 / MX6200 1.0.14，JNAP `StopBlinkingNodeLed`，`setup.lua` 中 `delayTimer` 进入 `os.execute` |
| JNAP action | `http://linksys.com/jnap/nodes/setup/StopBlinkingNodeLed` |
| 本地 NVD 缓存 | `data/nvd.sqlite3` 中没有 `CVE-2026-155219` |
| 本地参考 | `data/cve-references/CVE-2026-155219.txt`（NVD 描述 + 公开报告要点） |

公开报告的静态结论是 `setup.lua` 中 `input.delayTimer` 被 `tostring` 后拼入 shell 命令；但本次
`autopilot` 没有走到动态阶段，因此不能把静态命中当成 RCE 结论。

## 2. 执行与结果

### 2.1 正式 autopilot（CVE-2026-155219）

执行命令的主干：

```powershell
$env:MANGO_VM_SUDO_PASSWORD = '<VM sudo password>'
python -X utf8 agent.py autopilot `
  --outdir runs\autopilot-linksys-mbe7000-v3 `
  --rootfs D:\chatgpt\cross-fw\linksys-mbe7000\rootfs `
  --binary D:\chatgpt\cross-fw\linksys-mbe7000\rootfs\usr\sbin\jnap `
  --ssh-target vboxuser@192.168.56.101 --ssh-key runs\pilot-vm\id_ed25519 `
  --remote-rootfs /home/vboxuser/cross-fw/linksys-mbe7000/rootfs `
  --remote-workdir /home/vboxuser/mango-autopilot/pilot-linksys-mbe7000-v3 `
  --cve CVE-2026-155219 --chain-engine auto
```

结果：

| 阶段 | 结果 | 说明 |
|---|---|---|
| unpack | completed | 本地 rootfs |
| binary | completed | `jnap`，SHA-256 与预期一致 |
| static_scan | completed | C source-sink 去重后 2 个；Lua sink **22 个** |
| cve_mapping | **failed** | 模型把 endpoint 识别为 JNAP action URL，标准映射和 raw 回退都被本地路径校验拒绝 |
| study / probe / adapter / dynamic | 未执行 | 在映射阶段终止 |

静态阶段新增的 Lua 结果里，目标命中为：

- 文件 `usr/local/lib/lua/5.1/setup.lua:535`
- 函数 `_M.stopBlinkingNodeLed`（定义在第 528 行）
- 字段 `delayTimer`（第 532 行）
- sink `os.execute(_M.CMD_STOP_PUB_BLINK_NODE_LED:format(delay))`
- 置信度 `high`

映射失败的具体错误：

- 标准结构化映射：`ValueError: CVE mapping endpoint must be a local absolute path`
- sparse raw 回退：`ValueError: raw CVE mapping endpoint must be a local absolute path`
- 模型给出的 endpoint：`http://linksys.com/jnap/nodes/setup/StopBlinkingNodeLed`
- 回退时调用的是 raw HTTP/DoS 映射，不是 JNAP 协议映射；它同样无法表示该 action。

证据：

- [job.json](evidence/2026-12-31-autopilot-linksys-gap/autopilot/job.json)
- [multi-scan.json](evidence/2026-12-31-autopilot-linksys-gap/autopilot/multi-scan.json)
- [multi-scan_lua.json](evidence/2026-12-31-autopilot-linksys-gap/autopilot/multi-scan_lua.json)
- [标准映射响应](evidence/2026-12-31-autopilot-linksys-gap/autopilot/cve-map-response.json)
- [raw 回退响应](evidence/2026-12-31-autopilot-linksys-gap/autopilot/cve-raw-map-response.json)
- [validation-errors.json](evidence/2026-12-31-autopilot-linksys-gap/autopilot/validation-errors.json)

### 2.2 Linksys adapter 自动发现

单独运行 `new_firmware_pipeline.run_ssh_pipeline(..., stop_after_adapter=True)`，关闭旧 hints
（`auto_hints_enabled=False`），使用 runtime profile 参与修复，最大 4 轮、总预算 60k tokens。
结果不是 accepted，而是：

- `stage = runtime_repair_failed`，`status = runtime_repair_failed`
- 3 轮，157.6 秒
- repair ledger 记录 3 次调用、**67,657 tokens**（超过 60k 预算）
- 最终没有生成 accepted adapter

各轮失败点：

| 轮次 | 失败点 | 现象 |
|---|---|---|
| 1 | `prepare_runtime_and_start_httpd` / `start_process` | `syscfg init (-12)`；`service_httpd.sh` 只打印 usage；repair 输出被截断（`finish_reason=length, total_tokens=20221`） |
| 2 | `prepare_runtime_and_start_httpd` / `wait_port` | 端口等待超时；runtime probe 记录 LAN 地址 `192.168.1.1`，并发现缺少 `ld-musl-armhf.so.1`、`libpcre.so.0` |
| 3 | HTTP 验收 `http_request` | 对 `/jnap/core/GetAdminPasswordAuthStatus` 收到 404；随后 repair 模型连续 3 次触发 `OnlineBudgetExceeded: max_total_tokens=60000` |

发现阶段识别出了 `lighttpd`、`service_httpd.sh`、JNAP admin-auth 相关配置和 `/usr/sbin/tr069`，
但自动修复仍尝试用 `service_httpd.sh`/端口 80，而不是最小 JNAP 运行时需要的：

- `chroot` + `qemu-arm-static`；
- `syscfg_create` / `syscfg set` / `syscfg commit`，以及 `syseventd`；
- 最小 `lighttpd.conf`，监听 `127.0.0.1:8085`（MBE7000；MX6200 为 8086）；
- `/JNAP/` → `/www/JNAP/index.cgi`（symlink 到 `/usr/sbin/jnap`）；
- `libjnap_*.so` 所在的 `/usr/sbin/tr069` 路径和 `LD_LIBRARY_PATH`；
- `admin:admin` 认证和（MX6200 额外的）`admin_auth_failed_limit` / `jnap_auth_failed_attempts` seed。

证据：

- [result.json](evidence/2026-12-31-autopilot-linksys-gap/adapter-discovery/result.json)
- [discovery.json](evidence/2026-12-31-autopilot-linksys-gap/adapter-discovery/discovery.json)
- [proposed-adapter.json](evidence/2026-12-31-autopilot-linksys-gap/adapter-discovery/proposed-adapter.json)
- [repair-ledger.json](evidence/2026-12-31-autopilot-linksys-gap/adapter-discovery/repair-ledger.json)
- [rootfs-preflight.json](evidence/2026-12-31-autopilot-linksys-gap/adapter-discovery/rootfs-preflight.json)

### 2.3 已有的 JNAP 最小运行时基线（非本次 autopilot 动态结果）

仓库里已有一轮人工构造的最小运行时记录，可作为后续自动化的目标基线：
[Linksys JNAP 最小运行时说明](evidence/2026-12-31-linksys-mbe7000-mx6200-static/jnap-runtime-notes.md)。

该基线显示：

- `delayTimer` 为整数 `0`/`1` 时 action 返回 `OK`；
- 字符串或注入 payload（如 `"0; touch /tmp/..."`）被 HDK schema 拒绝，返回
  `_ErrorInvalidInput`；
- 未认证请求返回 `_ErrorUnauthorized`；
- 测试的 marker 文件均不存在；
- 公开的字符串命令注入 PoC 在 MBE7000/MX6200 1.0.14 上**没有复现**。

这意味着后续即使把 JNAP 自动化打通，这个 CVE 也很可能应得到“schema 拒绝/no marker”的
动态证据，而不是 `dynamic_marker_confirmed`。

## 3. 本次补上的通用能力

1. **本地 NVD 缺失时的参考回退**
   - `lookup_nvd()` 在 SQLite 缓存没有该 CVE 时，会读取 `data/cve-references/` 中同 CVE 的
     本地参考文本；仍找不到才抛错。
   - 新增本地参考 `data/cve-references/CVE-2026-155219.txt`，并补了 3 个单元测试
     （缓存优先、缺失回退、缺失且无参考报错）。
   - 这解决了“本地 NVD 缓存落后于新 CVE 时无法开始映射”的问题，但本地参考仍需人工/外部
     流程放入，并未实现自动抓取。

2. **autopilot 静态阶段接入 Lua 扫描**
   - `stage_static_scan()` 现在运行 `classes=['sink', 'credentials', 'lua']`；
   - 在 `job.static_scan` 中记录 `lua_candidates` 和 `lua_output`；
   - 本次成功从 185 个 Lua 文件中找到 22 个 sink 候选，并命中目标
     `stopBlinkingNodeLed` / `delayTimer`。
   - Lua 扫描器本身此前已存在，这次补的是 autopilot 的接入和报告字段。

3. **报告说明更新**
   - 静态阶段报告现在同时显示 C 候选和 Lua sink 数量；

全量测试：**962 tests OK（skipped=10）**。

## 4. 仍然缺失的能力

| 优先级 | 缺口 | 证据/原因 | 可能的通用补法 |
|---|---|---|---|
| P0 | **JNAP action 无法表示** | 映射输出是 `http://linksys.com/jnap/<action>`，现有 schema 只要本地绝对路径；标准映射和 raw 回退都拒绝 | 新增显式 `mode=jnap` 或 `endpoint_type=jnap_action`；只接受受控的 `http://linksys.com/jnap/...` action 格式，不能简单放开任意 URL |
| P0 | **JNAP probe 生成** | 需要 `POST /JNAP/`、`X-JNAP-ACTION`、JSON body `{"delayTimer": ...}`、`Authorization` + `X-JNAP-Authorization` Basic 头；现有 form/raw/DoS probe 不会生成这些 | 在 probe 生成器中增加 JNAP 模板，并把 action、参数、auth、control/trigger 分开建模 |
| P0 | **Lua 函数到 CVE 的绑定** | 模型映射的函数在 `setup.lua`（Lua），不在 `jnap` ELF；IDA C Study 无法按函数名定位 | 将 Lua 候选（文件/函数/字段/sink 行）与 CVE 映射关联；Lua 命中时跳过 C 函数 Study 或走 Lua 专用 Study，而不是简单失败 |
| P0 | **JNAP/lighttpd 运行时未自动适配** | 自动发现 3 轮失败；缺 `syscfg`/`syseventd`、最小 `lighttpd.conf`、`/usr/sbin/tr069`、qemu、认证 seed 和正确端口/路径 | 增加 Linksys/JNAP runtime profile，或让 runtime probe 支持 `syscfg`、`syseventd`、自定义 lighttpd 配置和 `/JNAP/` CGI 映射 |
| P1 | **JNAP 认证与验收** | 需要 `admin:admin`、`X-JNAP-Authorization`，以及 `CheckAdminPassword3` 验收；MX6200 还要 seed 限流状态 | 在 runtime profile / adapter 中记录认证 seed 和验收 action；同时保留未认证负向用例 |
| P1 | **JNAP 动态判定边界** | HDK schema 拒绝字符串 payload；没有 marker、没有崩溃，不应硬判 RCE | 在动态结果中显式记录 `schema_rejected` / `dynamic_no_crash`，并保留响应体作为证据 |
| P1 | **adapter repair 输出截断与预算** | 第 1 轮 repair 输出 `finish_reason=length, total_tokens=20221`；第 3 轮 60k 预算被越过到 67,657 | 压缩 repair prompt/限制输出长度；在发起调用前检查剩余预算，超限前停止并给出明确失败原因 |
| P2 | **NVD/参考自动同步** | 本地缓存缺 `CVE-2026-155219`；参考文件需手工放入 | 增加 NVD API 拉取和 references 入库流程，并保留离线参考回退 |

## 5. 建议的下一步

1. 先实现 `jnap` 映射模式和 JNAP probe 模板，并保证 action URL 只允许受控的 JNAP action；
2. 把 Lua 候选与 CVE 映射绑定，让 `stopBlinkingNodeLed` 这类 Lua handler 不再依赖 C ELF 的函数解析；
3. 增加 Linksys/JNAP runtime profile（syscfg、syseventd、lighttpd、`/JNAP/` CGI、tr069 库路径、
   qemu、admin 认证 seed、8085/8086 端口）；
4. 用 `CheckAdminPassword3` 和 `StopBlinkingNodeLed` 做认证/未认证及 schema 拒绝的端到端证据，
   不要把“HDK schema 拒绝”误判为 RCE；
5. 修复 adapter repair 的预算与截断问题，再跑一次带运行时 profile 的自动发现。

## 6. 证据索引

- 正式 autopilot 失败证据：[autopilot](evidence/2026-12-31-autopilot-linksys-gap/autopilot/job.json)
- 静态扫描（含 Lua 目标）：[multi-scan_lua.json](evidence/2026-12-31-autopilot-linksys-gap/autopilot/multi-scan_lua.json)
- 适配器发现失败证据：[result.json](evidence/2026-12-31-autopilot-linksys-gap/adapter-discovery/result.json)
- JNAP 最小运行时基线：[jnap-runtime-notes.md](evidence/2026-12-31-linksys-mbe7000-mx6200-static/jnap-runtime-notes.md)
- 本地 CVE 参考：[CVE-2026-155219.txt](../data/cve-references/CVE-2026-155219.txt)

本次运行没有获得新的动态 verdict；以上动态结论边界以 2.3 的已有最小运行时记录为准。
