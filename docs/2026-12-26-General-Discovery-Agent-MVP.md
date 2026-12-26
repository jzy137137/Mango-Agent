# General Discovery Agent MVP — 通用探索层

日期：2026-12-26。

## 目的

前一阶段 RuntimeAgent 的 9 个 action / probe / 描述仍是人工为 LN1400 写的。
本层开始去掉这个人工 adapter：只给未解包 rootfs 和通用只读工具，让本地模型自己探索，
最终输出一个 `adapter` 草案（goals / probe / actions）。

## 新增 `mango/dynamic/discovery_agent.py`

### DiscoveryWorkspace（只读、rootfs 限定）

提供给模型的工具：

- `list_dir{rel,limit}`
- `stat_path{rel}`（lstat：type/size/symlink target）
- `read_text{rel,offset,limit}`
- `find_files{pattern,limit}`
- `search_text{pattern,glob,limit,ignore_case}`

安全边界：

- 所有路径必须是 rootfs 内相对路径；绝对路径/`..` 越界拒绝
- `read_text` 解析符号链接后检查仍在 rootfs 内；逃逸的 symlink 拒绝
- 每个工具结果有 limit；不提供 shell、不提供写文件工具
- `emit_adapter` 只做 schema 校验（name/goal/probe/actions 非空），不执行模型提出的动作

### DiscoveryAgent 循环

每轮把 top-level 列表、最近 5 条 trace、目标发给本地模型；模型只回一个 JSON：

```json
{"tool":"read_text","args":{"rel":"etc/system_defaults"},"reason":"find admin defaults"}
```

或：

```json
{"tool":"emit_adapter","args":{"adapter":{...}}}
```

输出 `status=adapter_proposed` + validated adapter + trace；预算耗尽/model error 均有明确 status。

## 单测

`tests/test_discovery_agent.py` 5 个：
- list/stat/read/search/find
- 路径越界拒绝
- 假模型工具循环 → emit adapter
- malformed adapter 后下一轮继续
- validator

全量：**465 passed / 2 skipped**。

## 尚未完成（下一轮）

- 尚未用真实 7B 在干净 rootfs 上运行 DiscoveryAgent
- 输出的 adapter 只是提案，尚未由通用 executor 自动执行/验收
- 还没有把 `DiscoveryAgent` 产出的 adapter 自动转成 `RuntimeAction` 并跑通
- 仍需要验证“新固件无需人工 action 表”的实际成功率


## Live run: 7B 在干净 LN1400 rootfs 上的 6 次探索（负结果）

对象：`rootfs-discovery1`（从原始 FW 重新解出，无 qemu / tmp/var / tr069 / syscfg），
没有给 LN1400 的 action 表，只给 DiscoveryWorkspace 的 5 个只读 tools + emit_adapter。

| run | status | rounds | elapsed_s | 结果 |
|---|---:|---:|---:|---|
| 1 | budget_exhausted | 12 | 61.1 | 模型一直传 `/etc`，被绝对路径校验拒绝（已修：chroot-style `/etc` 等价 rootfs `etc`） |
| 2 | budget_exhausted | 15 | 120.2 | 列 `etc` 后一直 `find_files '*/auth*'` 无结果（已修：fnmatch 递归 + duplicate 提示） |
| 3 | budget_exhausted | 15 | 139.1 | 找到 `secure_config.conf`、JNAP auth 文件；duplicate 反馈出现但 7B 仍重复 |
| 4 | budget_exhausted | 18 | 180.8 | 读到 auth 相关脚本/文件；仍循环；加 `blocked_calls`/`last_successful_observation` |
| 5 | budget_exhausted | 20 | 748.9 | 沿建议读了一堆 IGD XML、etc config；未 emit；加紧凑摘要 + 关键词优先 suggestions |
| 6 | budget_exhausted | 16 | 433.3 | 找到 etc/init.d 并尝试 `StartWebInterface.sh`（实际不存在，模型幻觉），仍未 emit |

结论（负结果，不夸大）：
- 7B 能使用只读 tools 并自主探索；它确实找到 `/etc/system_defaults` 相关目录、
  `secure_config.conf`、JNAP auth 模块等线索。
- 6 次均未达到 `adapter_proposed`，0 个 adapter；后半段反复重复调用或猜不存在的文件。
- controller 的几处已修：chroot-style 路径、fnmatch 递归、压缩结果、duplicate 标记、
  suggestions 过滤已试调用、关键词优先。修完后仍有 7B 指令遵循/长逻辑不足。
- 这说明一个 important boundary：**“能思考” ≠ “7B 在 8K 上下文 + 纯只读工具下能自主完成
  多步固件适配”**。该 General Discovery Agent MVP 未完成，goal 保持 active。
- 证据：`docs/evidence/2026-12-26-discovery-agent-live/`（6 个 result + log 保留）。

下一步方向：给通用 `rootfs_briefing`（通用关键词索引）/更强的分阶段 prompt，或换更大模型；
但在这台机器上本轮已把 7B 路径走到底。


### Run 7（briefing 后）— 找到 service_httpd.sh，但仍未收敛

加了通用 `build_rootfs_briefing` 后（keyword_files / init_scripts / dangling_symlinks
/ system_defaults_admin_lines / jnap_action_urls），第 7 次（16轮，693.6s）模型：
- 直接从 `etc/init.d` 开始，找到并读完 `service_httpd.sh`（可见 `/usr/sbin/tr069`）
- 仍随后重复 read_text 12 次，budget_exhausted，未 emit adapter

结论：briefing 提高了首轮方向正确性，但 7B 依然不能稳定把多轮工具结果归纳成 adapter；
7 次 live 全为 budget_exhausted（0 adapter）。证据已加入本轮目录。


## Round 3: Staged Discovery——窄问题事实抽取可行

第 7 轮后改用分阶段：`mango/dynamic/staged_discovery.py`

1. 从通用 briefing 的 init_scripts 里选 HTTP/web 相关脚本（当前 LN1400 选到
   `etc/init.d/service_httpd.sh`；修了会把同名目录选中的 bug，init_scripts 只收 file/symlink）
2. 读其前 5000 字符
3. 只让 7B 抽取该文本中明确出现的事实：service_binary / library_paths /
   sourced_files / config_files / runtime_dirs / syscfg_keys / admin_auth_related /
   missing_paths / notes
4. 输出 `status=facts_extracted`

**Live 结果**（clean rootfs-discovery1，7B）：
- status facts_extracted，71.2s，service_script=etc/init.d/service_httpd.sh
- library_paths: ["/usr/sbin/tr069"]
- syscfg_keys 包含 `http_admin_user`、`http_admin_password`、`ldal_wl_passphrase`
- runtime_dirs 包含 `/var/run`、`/tmp/var/config` 等
- admin lines from briefing 包含 `http_admin_user`, `http_admin_password` hash 等
- dangling symlinks 包含 `var -> /tmp/var` 等
- 噪声：模型把一些 config_files/missing_paths 列得过多/不准（如把 `${SYSCFG...}` 当文件），
  但关键事实抓到了

结论：**7B 在窄问题事实抽取上明显可行**（之前 16 轮自由探索为 0 adapter），
下一步是把 facts + briefing 自动拼成 executable adapter（还需 adapter composer /
executor 以及自动验收）。


## Round 4: AdapterComposer——facts → adapter draft（schema 行，但未通过 grounding）

新增 `mango/dynamic/adapter_composer.py`：
- 输入 StagedDiscoveryAgent 的 facts + briefing
- 7B 输出 `{name,goal,probe,actions}`（每个 action 可带 description/preconditions/effect/steps/evidence）
- 用 `validate_adapter` 校验最小 schema
- `grounding_warnings()` 检查 evidence：未解析 `${...}`、通配符、路径不存在、无 evidence

真实 7B composer 试探（host-side，使用 staged2 的真实 facts）：
- `name=HTTP Service Bootstrap`
- 1 个 probe（GET `http://localhost:80/.htpasswd`）
- 2 个 action：`StartHTTPService` / `AuthenticateAdmin`
- schema 通过（status=adapter_proposed）
- **accepted=false**：
  - AuthenticateAdmin 的 evidence 用了 `${SYSCFG_http_admin_password}` / `${SYSCFG_http_admin_user}`（未解析）
  - step 是 `kind=execute` 的 `service_httpd start`，不是已实现的通用 executor 可执行操作
  - 没有真正运行 probe/actions，因此没有“自动验收”

结论：从 facts 自动“写出 adapter 草案”现在可行；但“可执行 + 自动验收”仍缺一层：
需要把 step kinds 映射到真实通用执行器（或让模型只用已支持的原语），并把 grounding warnings
反馈给模型重写。本轮不把它当完成，goal active。


## Round 5: grounding 反馈重写（7B 指令遵循失败）

- 把第 4 轮草案 + 2 条 unresolved evidence warning 反馈给 7B 要求只改 evidence：
  - max_tokens=1200：`finish_reason=length`，输出被截断
  - max_tokens=2500：模型把输入 payload（facts/warnings/previous_adapter）原样回显，
    没有生成新 adapter（`repair_attempt_echo.json`）
- 结论：这不是 controller 少了一个 bug，而是 **Qwen2.5-7B 在长上下文/结构化改写上
  的指令遵循能力不足**。同一 blocker 已在连续多轮（run1-7 free loop、facts composer、
  warning repair）重复出现。


## Hybrid 恢复（2026-12-26，用户批准线上+本地）

- DeepSeek key 通过 DPAPI `secrets/api-key.dpapi` 可加载；config 有 DeepSeek 且原代理 7897 不可用。
- 关键发现：`https://api.deepseek.com/chat/completions` POST 会挂；**`/v1/chat/completions` 可用**。
  `urllib/http.client` 解析到 IPv6 后 timeout；`curl.exe --ipv4` 成功。
- 新增 `mango/dynamic/online_client.py`：OnlineChatClient（curl --ipv4, /v1 规范化, calls/usages/token 预算）
- 新增 `mango/dynamic/hybrid_discovery.py`：online_compose(staged_result, workspace, online_config)
  超 2 calls / 8000 tokens 会 OnlineBudgetExceeded。
- 小连通测试：1 call / 18 tokens / 1.8s，返回 `{"ok":true}`。
- DeepSeek 用真实 staged facts 做 AdapterComposer：
  - 一次 max_tokens=1500：completion 1500, finish=length，输出被截断，解析成单 probe；
  - response_format=json_object, max_tokens=3000：completion 1176, finish=stop，完整 schema（3 probes / 3 actions），
    但 actions 只是“检查/枚举”，steps 是描述字符串不是可执行原语，evidence 仍有 2 条 `${SYSCFG_...}` → grounding 不通过。
- 结论：线上强模型比 7B 能产出完整结构化草案，但“可执行 + 自动验收”仍未达到。
  下一步：给 online 约束可用 step kind（真实 executor 原语），或让 DeepSeek 跑完整 tool 循环；仍 goal active。


### Round 6: Hybrid actionable adapter（DeepSeek）

用受限 step kinds 的 prompt（mkdir/symlink/copy_file/write_text/chroot_exec/start_process/wait_port/http_request）
让 DeepSeek 从同一份 staged facts 生成“可执行”草案：

- 第一次（2500 tokens cap）finish_reason=length（截断；usage 未记录是 client 当时缺点，已修：now records usage before raising）
- 第二次 max_tokens=4000：usage 1678+750=2428，6.4s，finish=stop
- name `jnap-http-bootstrap`，2 probes，5 actions（create_runtime_dirs / link_lighttpd_conf /
  seed_admin_auth / start_httpd / verify_jnap），steps 全部使用允许的 kind
- 但内容仍有错误假设：`start_process argv=["/usr/sbin/tr069"]`（不是可执行服务命令）、
  直接 write_text htpasswd；需真实 AdapterExecutor 试跑反馈/重写
- client 修：truncated 情况下也记录 calls/total_tokens 并保留 `last_truncated_content`


## Round 7: AdapterExecutor 首跑 + auto-rollback

新增 `mango/dynamic/adapter_executor.py`：
- chroot 语义 rootfs 路径解析（绝对 symlink 如 `/var -> /tmp/var` 仍解析在 rootfs 内）
- 支持的 step kinds: mkdir / symlink / copy_file / write_text / chroot_exec /
  start_process / wait_port / http_request
- 遇到 unknown kind、source 不存在、qemu 缺失等写 step_failed history
- CLI `--snapshot` 用 DirectorySnapshot 先快照，失败自动 restore

跑 DeepSeek `jnap-http-bootstrap` 草案（干净 rootfs-discovery1 + snapshot）：
- create_runtime_dirs: mkdir /var/run OK; mkdir /tmp/var/config OK
- link_lighttpd_conf: 现有 symlink /etc/lighttpd.conf -> /tmp/lighttpd.conf 相同（noop）OK
- 下一步 copy_file src=/etc/init.d/service_httpd/lighttpd.conf **失败**（真实不存在）
- status=step_failed，failed_action=link_lighttpd_conf，rolled_back=true
- 真实目录里文件是 `lighttpd-rainier-conf.lua`（service_httpd.sh 会调用它生成配置）
- 下一步：把这条真实 failure 回传 DeepSeek 做一次 repair；并提醒 qemu 缺失会让 start_process 失败


## Round 8: repair 两轮 + 执行器权限 bug

- 第一轮 repair（3889 tokens）加了 install_qemu copy_host_file、把 source 改为
  `/etc/init.d/service_httpd/lighttpd-rainier-conf.lua`；执行到 start_httpd 前全部成功，
  但 chroot qemu 报 Permission denied。是我的 executor：shutil.copyfile 没保留执行位，
  已改 copy2。
- 改 copy2 后同一 adapter 到 start_httpd 返回 rc1（stderr空）；查询发现
  `/usr/sbin/tr069` 不存在（它是 LD_LIBRARY_PATH 的目录，不是命令）。
- 第二轮 repair（3870 tokens）把 start_httpd 改成
  `["/bin/sh","/etc/init.d/service_httpd.sh","start"]`，但**回退**把 lighttpd source
  又写回不存在的 `/etc/init.d/service_httpd/lighttpd.conf`，未再执行。
- 本轮线上 2 calls / 7759 tokens（budget 8000）。后续先做 grounding precheck 再执行，
  避免这种 regression；并把实际目录 listing 一并给 repair。
- executor 改动：copy_host_file、chroot_exec.stdout_to、start_process stderr/returncode 捕获。


## Round 9: preflight + 反馈修理到 service_httpd.sh 实际启动日志

- 添加 preflight（检查 unsupported step、copy source、可执行入口）；成功抓过 r2 回退的 lighttpd.conf 缺失。
- 手动合并 r1(.lua 路径) + r2(service_httpd.sh 启动) → preflight_ok；exec6 start_httpd rc3:
  `ERROR: syscfg init (-12)`，usage 显示入口是 `httpd-start`。
- DeepSeek repair3（4254 tokens）加 init_syscfg 但用 `-c`；exec7 返回 usage 明确 `-f file`。
- 按 usage 手动把 `-c`→`-f`；exec8 wait_port 80 超时（当时 start_process PIPE 被 GC 的 bug）。
- 修 executor lifecycle：保存 Popen + log 文件 + terminate_children；清掉上次残留 qemu 进程。
- exec9 syscfg_create rc246：VM 有 2 个 stale SysV shm (0xed02b418/0xed02dae3)，清除后 exec10 syscfg 成功。
- exec10 start_httpd 真实日志（重要）：
  - `ifconfig: /proc/net/dev: No such file or directory` / `br0: Device not found`
  - `/etc/init.d/service_httpd/lighttpd.conf` 不存在（脚本 fallback 路径）
  - line 344 `/service_httpd/block-interfaces: not found`（SELF_BIN/readlink 问题）
  - lighttpd: `a default document-root has to be set`
- 证明 loop 在真实反馈上迭代：preflight→exec→DeepSeek repair→exec→manual usage fix→shm
  cleanup→能读 service script 真实日志；仍未 accepted。


## Round 10: known-good flow → allowed-step adapter → ACCEPTED

- DeepSeek 把上一轮已成功的 LN1400 RuntimeAgent 流程转成 11 actions / allowed step kinds
  （usage 1720+1447=3167 tokens，6.3s），name=ln1400-runtime-agent
- preflight_ok；第一次执行到 start_syseventd（rc0 daemonized 被误判失败，已修：rc0 视为 daemonized
  成功）；第二次到 start_lighttpd/wait_port 8085 成功，verify_auth ConnectionRefused——因为
  http_request 没给 port，默认 80。补 args.port=8085 后重跑。
- **最终 exec13: status=executed，11 actions，最后 step verify_auth
  HTTP 200, body `{"result":"OK","output":{"isPasswordValid":true}}`；没有 step fail，没有 rollback。**
- 这证明 hybrid path 可以产出并能真实执行/验收 adapter：本地 facts → DeepSeek 高层/合成
  → allowed-step AdapterExecutor → 真 rootfs 执行 → CheckAdminPassword3 OK。
- 证据：`docs/evidence/2026-12-26-hybrid-known-good-acceptance/`
