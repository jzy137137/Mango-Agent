# 多固件候选驱动完整链路验证

日期：2027-01-01  
目标：验证同一套“静态候选提取 → 模型 Study/工具补证据 → 静态后 CVE 复核 → 动态验证 → 正向证据”流程在多厂商、多架构固件上的表现。  
口径：这是**流程验证**，不是盲测或 recall/precision 评估；候选选择和动态 adapter 部分使用了仓库已有证据。

## 1. 总览

| 固件 | 架构 / 协议 | 静态输入 | 选中候选 | 静态后 CVE 复核 | 动态结果 |
|---|---|---|---|---|---|
| Edimax BR-6478AC V2 v1.23 | MIPS32 LE / Boa / form | fresh `batch --collect-only`：119 overflow 候选 | `C0035 formWlSiteSurvey @ 0x48b538` | `CVE-2026-12806` | 2/2 链 `dynamic_crash`（2048B SIGSEGV） |
| D-Link DIR-825 Rev.B 2.10WWB01 | MIPS32 BE / httpd / form | fresh `batch --collect-only`：39 cmdi 候选 | `C0017 sub_413C60 @ 0x413c60` | `CVE-2020-10213` | 1/1 函数 positive；1 条链 `dynamic_confirmed`（24B 命令注入，marker=`x`） |
| Tenda AC18 V15.03.05.19(6318) | ARM32 LE / httpd / NVRAM shim / form | fresh `batch --collect-only`：294 overflow 候选 | `C0052 GetParentControlInfo @ 0x835ec` | `CVE-2025-14992`（描述版本为 15.03.05.05） | 2/2 链 `dynamic_crash`（2048B SIGSEGV） |
| D-Link M32 1.11B02 | AArch64 LE / httpd / multipart upload | 复用已有静态 Study reports | `sub_417280`、`sub_419930` | 本地 NVD 无函数名匹配 | 2/2 函数 positive；2 条链 `dynamic_confirmed`（multipart filename 命令执行） |

本轮新增执行口径：

- **fresh 静态 + Study**：DIR-825、Tenda AC18；Edimax 的 fresh 静态 + Study 在前一轮已完成，本轮纳入对比。
- **复用静态 Study 报告**：M32（已有 `sub_417280` / `sub_419930` 报告；因当前工作机 IDA64 模块加载异常，没有重跑静态）。
- **动态阶段**：四个目标都使用了仓库已有、已 accepted 的 adapter；Edimax 的 fresh adapter discovery/repair 在前一轮已验证，DIR-825 / AC18 的 adapter 复用历史 accepted 结果，M32 复用 strictblind v1 adapter。本轮没有重新做四个目标的 fresh adapter discovery。
- **CVE**：只在静态候选和 Study 完成后做本地 NVD 核对，没有用于选候选或驱动 Study。

### 1.1 汇总指标

- 4/4 目标进入动态并得到正向证据；
- 5/5 选中函数为 positive：
  - Edimax：`formWlSiteSurvey`；
  - DIR-825：`sub_413C60`；
  - AC18：`GetParentControlInfo`；
  - M32：`sub_417280`、`sub_419930`；
- 8 条进入动态队列的链中，7 条得到 `dynamic_crash` / `dynamic_confirmed`；
- 动态证据类型覆盖：SIGSEGV 崩溃、命令执行 marker、multipart 文件名命令执行；
- 架构覆盖：MIPS32 LE、MIPS32 BE、ARM32 LE、AArch64 LE；
- 认证/运行差异覆盖：无认证或 adapter 内置认证、HTTP form、multipart、NVRAM shim、`/proc` 会话持久化、逐链服务重启。

> 这里不能推出“工具在未知固件上的召回率/查准率”，因为候选选择使用了静态图线索和仓库已有正向线索，且部分动态 adapter/静态 reports 是复用的。

## 2. Edimax BR-6478AC V2：崩溃链

Edimax 详情见前一轮报告：[Edimax 候选驱动完整链路验证](2027-01-01-Edimax-Candidate-Fullchain-Validation.md)。

关键结果：

- fresh `batch --collect-only`：119 个 overflow 候选；
- 候选 `C0035 formWlSiteSurvey @ 0x48b538`，静态候选板显示 2 处 `strcpy`；
- Study：5 次模型请求、54 次工具调用、10 条链、2 条动态队列，decision `keep`；
- 静态后本地 NVD：`CVE-2026-12806`；
- 动态：修复 guard 字段补齐后，2/2 链在 `selSSID=2048B` 时 SIGSEGV；64/200/512/1024B no-crash；
- 该目标同时暴露并修复了两个通用缺口：
  1. 动态请求没有消费 Study guard 字段（`done`、`selChan` 等）；
  2. `OnlineChatClient` 与 FirmAgent 的 `chat(messages)` 调用签名不一致。

证据目录：[2027-01-01-edimax-candidate-fullchain](evidence/2027-01-01-edimax-candidate-fullchain/)。

## 3. D-Link DIR-825 Rev.B 2.10WWB01

### 3.1 资产与入口

- rootfs：`D:\chatgpt\cross-fw\dlink-dir825\rootfs`
- ELF：`D:\chatgpt\cross-fw\dlink-dir825\rootfs\sbin\httpd`，SHA-256 `6e6b2590d291be3c0cadea95e2dd82ee0b28c7e0c9802511bda970f5d97c508f`
- 架构：MIPS32 big-endian
- IDA：`D:\chatgpt\cross-fw\dlink-dir825\rootfs\sbin\httpd.idb`
- support/runtime profile：无（v14 记录 profile-less）；动态使用历史 accepted adapter
- 远端 rootfs：`/home/vboxuser/dir825-rootfs-clean-20261228e`

### 3.2 静态候选与 Study

fresh 候选收集：

```powershell
python -X utf8 agent.py batch D:\chatgpt\cross-fw\dlink-dir825\rootfs\sbin\httpd `
  --focus cmdi --method study --dynamic `
  --rootfs D:\chatgpt\cross-fw\dlink-dir825\rootfs --port 80 `
  --run-dir runs\dir825-fullchain-20270101 --collect-only
```

结果：**39 个 cmdi 候选**；`C0017 sub_413C60 @ 0x413c60` 在候选板中有 4 处 `system` 引用。选它做 Study。

第一次 Study 用了全局 `config.json` 中的 AC15 `flow_api_profile`，只得到 3 条 `sprintf` 链、0 条 dynamic queue，遗漏了 `wps_sta_enrollee_pin → system`。仓库已有按该 ELF SHA 命名的 reviewed profile：

`data\reviewed-profiles\6e6b2590d291be3c0cadea95e2dd82ee0b28c7e0c9802511bda970f5d97c508f.json`

使用临时配置 `--config runs\dir825-fullchain-20270101\config-dir825.json` 指向该 profile 后重跑 Study：

- `decision=keep`，**4 条链、2 条 dynamic queue**；
- 模型请求 **8 次**，工具调用 **58 次**；
- 关键链：`get_cgi("wps_sta_enrollee_pin") → system`；
- 端点：`POST /set_sta_enrollee_pin.cgi`；
- 另一条队列链：`html_response_page → sprintf`（本轮 no-crash）。

静态后本地 NVD 复核：

- 命中 **`CVE-2020-10213`**：D-Link DIR-825 Rev.B 2.10，`wps_sta_enrollee_pin` / `set_sta_enrollee_pin.cgi` 命令注入；
- 查询结果另含多个其他厂商的同参数条目，报告只将 DIR-825 对应条目作为复核结论。

证据：[batch.json](evidence/2027-01-01-multi-firmware-candidate-flow/dir825/static/batch.json)、[Study report](evidence/2027-01-01-multi-firmware-candidate-flow/dir825/static/study/C0017-413c60-v2/report.md)、[cve-lookup.json](evidence/2027-01-01-multi-firmware-candidate-flow/dir825/static/study/C0017-413c60-v2/cve-lookup.json)。

### 3.3 动态验证

使用历史 accepted adapter：

`docs\evidence\2026-12-29-dir825-strictblind-v14\accepted-adapter.json`

第一次直接 runner 预检后执行时，登录 POST 返回 200，但随后未认证的 `/index.asp` 仍是登录页，acceptance 失败。原因是 rootfs 内的 `/proc` 未挂载，DIR-825 的会话依赖 `/proc`；adapter executor CLI 会自动挂载，而直接 `new_firmware_runner` 启动服务时没有做这一步。

通用修复后在 runner 启动服务前调用 `runtime_env.ensure_proc_mounts`，重跑结果：

- `adapter: accepted`；
- dynamic pre-request 登录成功；
- `wps_sta_enrollee_pin=24B` 请求：`exec-confirmed`，effect=`x`；
- 请求体含伴生字段：
  `html_response_page=do_wps_save.asp&html_response_return_page=do_wps.asp&reboot_type=none&wps_sta_enrollee_pin=x%27%24%28echo+x%3Em13628fc6a9%29%27`
- 1 record / 1 positive，`sub_413C60`；
- count：`exec-confirmed=1`、`no-crash=5`；service identity `verified=true`；
- 另一条 `html_response_page → sprintf` 链在 64/200/512/1024/2048B 下均 no-crash。

证据：[dynamic result](evidence/2027-01-01-multi-firmware-candidate-flow/dir825/dynamic/result.json)、[dynamic.json](evidence/2027-01-01-multi-firmware-candidate-flow/dir825/dynamic/dynamic.json)、[accepted adapter](evidence/2027-01-01-multi-firmware-candidate-flow/dir825/dynamic/accepted-adapter.json)。

## 4. Tenda AC18 V15.03.05.19(6318)

### 4.1 资产与入口

- rootfs：`D:\chatgpt\mango-agent\runs\tenda-ac18-host\rootfs`
- ELF：`...\rootfs\bin\httpd`，SHA-256 `addecb1e2d5e7befe200b75d925c52d84f3d60db5f18c1071136648e0f70d388`
- 架构：ARM32 little-endian
- 健康 IDB 备份：`D:\chatgpt\cross-fw\tenda-ac18\httpd-rebuild4.bin.idb`（使用 Restore packed base 打开）
- support profile：`tenda-ac18-httpd`；动态 adapter 同时启动 `cfmd` 与 NVRAM shim（runtime-assisted）
- 远端 rootfs：`/home/vboxuser/cross-fw/tenda-ac18/rootfs`

### 4.2 静态候选与 Study

fresh 候选收集：

```powershell
python -X utf8 agent.py batch D:\chatgpt\mango-agent\runs\tenda-ac18-host\rootfs\bin\httpd `
  --focus overflow --method study --dynamic `
  --rootfs D:\chatgpt\mango-agent\runs\tenda-ac18-host\rootfs `
  --host 192.168.0.1 --port 80 --bootstrap /main.html `
  --run-dir runs\ac18-fullchain-20270101 --collect-only
```

结果：**294 个 overflow 候选**；`C0052 GetParentControlInfo @ 0x835ec` 在候选板中有 2 处 `strcpy` 引用。

Study 结果：

- `decision=keep`，**22 条链、2 条动态队列**；
- 模型请求 **5 次**，工具调用 **64 次**；
- 关键链：`mac → strcpy` 和 `mac → fprintf`；
- endpoint：`POST /goform/GetParentControlInfo`（registered handler）。

静态后本地 NVD 复核：

- 命中 **`CVE-2025-14992`**：Tenda AC18 15.03.05.05，`GetParentControlInfo` / `mac` / strcpy 栈溢出；
- 同时看到 `CVE-2025-25634`（AC15 15.03.05.19）；当前目标版本是 AC18 15.03.05.19，而 CVE-2025-14992 描述版本是 15.03.05.05，因此只陈述本机 3/3/2 链实测事实，不宣称该 CVE 公告明确覆盖 15.03.05.19。

证据：[batch.json](evidence/2027-01-01-multi-firmware-candidate-flow/ac18/static/batch.json)、[Study report](evidence/2027-01-01-multi-firmware-candidate-flow/ac18/static/study/C0052-835ec/report.md)、[cve-lookup.json](evidence/2027-01-01-multi-firmware-candidate-flow/ac18/static/study/C0052-835ec/cve-lookup.json)。

### 4.3 动态验证

使用历史 accepted adapter：

`runs\autopilot-ac18-cve2025-5606-v4\adapter-discovery\accepted-adapter.json`

第一次 runner 预检失败，因为 adapter 需要从 VM host 复制 NVRAM shim 和 nvram 二进制，而直接 runner 的 host-source 白名单之前只有 `/usr/bin/qemu-*`。adapter executor CLI 会从 adapter 推导 `/home/...` 白名单，runner 没有做；已补 `_host_source_allowlist(adapter)`。

第二次运行（timeout=4）时 adapter 已 accepted，但 control `GET /main.html` 超时，随后 chain 0 全部无响应、chain 1 逐步恢复返回 200/302，最终没有正例。将动态 timeout 提高到 **10 秒** 后重跑：

- `adapter: accepted`；
- chain 0 `GetParentControlInfo · mac=2048B` → **SIGSEGV**；
- 崩溃后服务重启成功，chain 1 `mac=2048B` 再次 **SIGSEGV**；
- 1 record / 1 positive，`GetParentControlInfo`；
- count：`crash=2`、`no-crash=8`；`dynamic_crash=2`；
- service identity `verified=true`，服务重启记录 1 次；
- 64/200/512/1024B 均 no-crash。

证据：[dynamic result](evidence/2027-01-01-multi-firmware-candidate-flow/ac18/dynamic/result.json)、[dynamic.json](evidence/2027-01-01-multi-firmware-candidate-flow/ac18/dynamic/dynamic.json)、[accepted adapter](evidence/2027-01-01-multi-firmware-candidate-flow/ac18/dynamic/accepted-adapter.json)。

## 5. D-Link M32 1.11B02（AArch64 补充样本）

### 5.1 静态输入

当前工作机的 IDA64 在加载 `arm64.dll` / `pc64.dll` 时出现模块加载错误，无法在本次会话中重跑 M32 fresh Study。因此复用仓库已有的 M32 静态 Study 报告：

- `sub_417280`：1 条链、1 条动态队列；
  - `multipart_filename filename → system`（`ws_cfgsave.c put_data`）；
- `sub_419930`：10 条链、1 条动态队列；
  - `multipart_filename filename → system`（`ws-flupl/ws_flupl.c`）。

两份报告均由 upload_filename 引擎产出，decision `keep`；动态端点为 multipart upload（`/cfgsave/upload` 与 `/flupl/nodered`）。

静态后本地 NVD 对 `sub_417280`、`sub_419930`、`ws_cfgsave`、`ws_flupl` 的查询没有匹配；函数名为 `sub_*`，NVD 名称匹配能力有限，这不等于“新漏洞”，只能说明本地名称索引未命中。

证据：[sub_417280 report](evidence/2027-01-01-multi-firmware-candidate-flow/m32/static/study/sub_417280/report.json)、[sub_419930 report](evidence/2027-01-01-multi-firmware-candidate-flow/m32/static/study/sub_419930/report.json)、[cve-lookup.json](evidence/2027-01-01-multi-firmware-candidate-flow/m32/static/study/sub_417280/cve-lookup.json)。

### 5.2 动态验证

使用历史 strictblind v1 accepted adapter：

`docs\evidence\2026-12-29-m32-strictblind-v1\accepted-adapter.json`

远端 rootfs：`/home/vboxuser/cross-fw/dlink-m32/rootfs`，binary `/usr/bin/httpd`，host `192.168.123.254:80`，arch `aarch64`。

当前动态引擎结果：

- adapter accepted；
- `sub_417280`：`POST /cfgsave/upload`，multipart filename 注入，`exec-confirmed`；
- `sub_419930`：`POST /flupl/nodered`，multipart filename 注入，`exec-confirmed`；
- 2 records / 2 positive；
- `dynamic_confirmed ×2`，service identity `verified=true`；
- marker 文件实际落在 rootfs：`/home/vboxuser/cross-fw/dlink-m32/rootfs/tmp/www3/maab20022e5` 与 `.../m2227e78faa`。

证据：[dynamic result](evidence/2027-01-01-multi-firmware-candidate-flow/m32/dynamic/result.json)、[sub_417280 dynamic](evidence/2027-01-01-multi-firmware-candidate-flow/m32/dynamic/sub_417280.json)、[sub_419930 dynamic](evidence/2027-01-01-multi-firmware-candidate-flow/m32/dynamic/sub_419930.json)、[accepted adapter](evidence/2027-01-01-multi-firmware-candidate-flow/m32/dynamic/accepted-adapter.json)。

marker 落盘记录：[marker-files.txt](evidence/2027-01-01-multi-firmware-candidate-flow/m32/dynamic/marker-files.txt)。

> M32 的动态同样复用了已有 accepted adapter；其静态 Study 是仓库既有报告，不是本轮 fresh Study。这个样本用于验证同一动态引擎在 AArch64 + multipart 上传路径上的表现。

## 6. 流程顺畅度与缺口

### 6.1 共同顺畅的部分

- 静态候选板能够给出函数 / 地址 / sink 图；模型可以从候选板选出可分析目标。
- Study 能在有正确 API profile 时稳定产出数据流链、端点/参数和动态队列。
- 动态引擎能复用 accepted adapter 启动服务，执行认证 pre-request、form/multipart 请求、健康控制、崩溃/命令执行判定、服务重启和 service identity。
- 四个目标均得到明确正向证据，没有出现“模型宣布成功但无动态证据”的情况。

### 6.2 本轮暴露的通用缺口

| 缺口 | 触发目标 | 影响 | 处理 |
|---|---|---|---|
| 动态请求没有补齐 Study guard 字段 | Edimax | 只发源参数，未进入漏洞分支，2 链 `dynamic_unverified` | 已修：`_guard_companion_fields` 从 report 聚合 guard/伪代码字段，作为 form/query companion 注入 |
| `OnlineChatClient` 调用签名不一致 | Edimax | FirmAgent LLM PoC 阶段 `missing 'messages'` | 已修：`_make_chat` 适配 `chat(messages)` 与 `chat(config, messages)` |
| 直接 `new_firmware_runner` 首次启动前未挂载 `/proc` | DIR-825 | 登录会话不持久，acceptance 失败 | 已修：初始 adapter 执行前调用 `ensure_proc_mounts` |
| 直接 runner 没有从 adapter 推导 host-source 白名单 | AC18 | NVRAM shim / nvram 复制被预检拒绝 | 已修：`_host_source_allowlist` 收集 `copy_host_file` 的 `/home/...` 目录 |
| 全局 `flow_api_profile` 会遮住按 ELF hash 匹配的 reviewed profile | DIR-825 | 第一次 Study 漏掉 `wps_sta_enrollee_pin → system` 链 | 本轮用临时配置指向 reviewed profile 后成功；建议后续支持按目标自动选择或在 profile 不匹配时给出提示 |
| AC18 在 4 秒 timeout 下 control/前链超时 | AC18 | 首次动态 0 正例 | 提高到 10 秒后 2 链均崩溃；建议评估控制请求的重试/稳定等待 |
| IDA64 模块加载失败 | M32 | 不能重跑 fresh Study | 本轮复用已有报告；需修复本机 IDA64 安装/路径或换环境 |
| 模型响应不稳定 | Edimax | fresh discovery 截断、repair 空内容，影响单命令自动闭环 | 见 Edimax 报告；尚未做自动重试/预算升级 |

已修复的代码和测试：

- [`mango/dynamic/dynamic_runner.py`](../mango/dynamic/dynamic_runner.py)：guard companion 字段补齐；
- [`mango/dynamic/new_firmware_pipeline.py`](../mango/dynamic/new_firmware_pipeline.py)：chat 客户端适配；
- [`mango/dynamic/new_firmware_runner.py`](../mango/dynamic/new_firmware_runner.py)：初始 `/proc` 挂载、adapter host-source 白名单；
- [`tests/test_guard_fields.py`](../tests/test_guard_fields.py)、[`tests/test_new_firmware_pipeline.py`](../tests/test_new_firmware_pipeline.py)、[`tests/test_new_firmware_runner.py`](../tests/test_new_firmware_runner.py) 对应覆盖。

全量测试：**986 tests OK（skipped=10）**。

## 7. 结论

1. **功能链在 4 个固件、4 种架构/协议上都能走通并产出正向动态证据**；这比单固件验证更能说明流程不是只为目标特例写的。
2. **最顺的是静态候选 → Study → 动态判定**：只要 API profile / 输入字段 / 运行前置条件到位，Study 和动态都能产生可核验的证据。
3. **主要的自动化摩擦不在判定本身，而在目标环境和模型侧**：
   - 每个目标的 API profile、host-source 白名单、`/proc` 挂载、认证 cookies、等待时间等前置条件需要正确配置；
   - fresh adapter discovery/repair 和 LLM 辅助阶段对模型响应稳定性敏感；
   - IDA 安装路径/模块加载问题会直接阻断 fresh Study。
4. **正向结果不是盲测**：Edimax、DIR-825、AC18 的候选带有历史线索；M32 直接复用了已有静态报告和 accepted adapter。后续若要做能力评估，需要用未参与过测试的固件和未知候选，冻结配置与超时，并统计每目标的候选/正向/漏报。

## 8. 相关文件

- [Edimax 单目标完整报告](2027-01-01-Edimax-Candidate-Fullchain-Validation.md)
- [DIR-825 证据](evidence/2027-01-01-multi-firmware-candidate-flow/dir825/)
- [Tenda AC18 证据](evidence/2027-01-01-multi-firmware-candidate-flow/ac18/)
- [D-Link M32 证据](evidence/2027-01-01-multi-firmware-candidate-flow/m32/)
- 历史 adapter 来源：
  - [DIR-825 v14 accepted adapter](evidence/2026-12-29-dir825-strictblind-v14/accepted-adapter.json)
  - [AC18 autopilot accepted adapter](evidence/2027-01-01-autopilot-ac18-cve2025-5606/adapter-discovery/accepted-adapter.json)
  - [M32 strictblind v1 accepted adapter](evidence/2026-12-29-m32-strictblind-v1/accepted-adapter.json)
