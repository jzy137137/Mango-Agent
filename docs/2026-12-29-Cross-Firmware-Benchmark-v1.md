# 跨固件 benchmark v1（2026-12-29 严格口径审计后）

日期：2026-12-29。

本表把当前通用代码在不同固件上的结果分开记录。**strict profile-less**
一律使用：

```text
--no-support-profile --no-runtime-profiles --no-auto-hints
```

并且要求**动态阶段**也禁用 support profile。validator 现在会检查每个 record 的
`dynamic_profile` / `dynamic_support_profile_enabled`，并拒绝声称 profile-less
但缺失动态审计或实际匹配到 profile 的结果。旧结果没有这些字段，不能直接沿用
strict 标签。审计见 `docs/2026-12-29-Strict-Profile-Audit-Correction.md`。

## strict profile-less（当前有效）

| 固件 | 结果 | truth tested / tp / fn | recall on tested | 证据 |
|---|---|---|---|---|
| Tenda AC18 15.03.05.19 | true-strict v1：36 records / 21 positive（19 truth + 2 unlabeled） | 32 / 19 / 13 | **0.5938** | `docs/2026-12-29-AC18-TrueStrict-v1.md` |

- accepted → dynamic_done；validator `ok=true / warnings=[] / blind_evidence=true`
- 36/36 record：`dynamic_profile=null`、`dynamic_support_profile_enabled=false`；
  `dynamic_profiles_used=[]`、`profile_assisted=false`、`support_profile_used=false`、
  `runtime_profiles_used=0`、`auto_hints_used=false`
- 初始 dynamic 得 6 个 positive；后置 coverage feedback 对 30 个非 positive
  report 运行，全部无错误，得到 15 个 coverage-only positive
- 21 个 positive 中 2 个（`fromAdvSetMacMtuWan`、`sub_7343C`）不在 truth 名单；
  不计入 truth recall。precision 仍因无负例 truth 为 `null`
- 只有 `fromSetSysTime` 最终 control 为 `no-listener`；按最终 control 有效口径
  为 tested 31 / tp 19 / recall 0.6129
- 与旧 AC18 profile-assisted baseline（22/32 = 0.6875）相比少 3 个 truth：
  `formSetIptv`、`formWifiWpsOOB`、`fromSetSysTime`；旧 baseline 也漏的另 10 个
  truth，本轮同样漏

## 已撤回 / 待重新审计

| 历史结果 | 历史数字 | 动态阶段证据 | 当前状态 |
|---|---|---|---|
| AC20 v33 | 14 / 13，recall 0.9286 | 14/14 个 auto-loop 使用 `ac20-httpd` | **撤回**：不是 profile-less |
| DIR-615 C2 v3 | 2 / 2 | 2/2 个 auto-loop 使用 `dlink-dir615c2-303` | **撤回**：不是 profile-less |
| AC18 v3 | 36 / 7，recall 0.2188 | 36/36 个 auto-loop 使用 `tenda-ac18-httpd` | **撤回**：由 true-strict v1 取代 |
| DIR-825 Rev.B v14 | 4 / 4 | 4/4 个 auto-loop `profile=null` | 待用动态审计字段重跑后恢复 |
| M32 v1 | 2 / 2 | 2/2 个 auto-loop `profile=null` | 待用动态审计字段重跑后恢复 |

旧 run 的 `blind_evidence=true` 只核对了 discovery/composer 元数据，没有核对
动态阶段，因此不能作为有效 strict 证明。具体路径和计数见
`docs/evidence/2026-12-29-strict-profile-audit-correction/auto-loop-profiles.json`。

## 6 case 回归（case_runner/auto_batch，与 strict 新 pipeline 分开）

| 回归 | 结果 |
|---|---|
| Round 25 最终（非 strict） | 第二次完整串行运行 **21/22（95.45%）**，6 个 case 均在本次首轮完成（仅漏 `sub_40f700`）；同代码首次完整运行 16/22，DIR-816L 0/6 no-listener，单 case 重跑 5/6 的合并结果为 21/22。首次 flake 保留披露。DIR-615、DIR-816L、Edimax 的记录仍有 support profile |
| 最终代码 6 case 复验（Round 36） | 在 guard-field corpus 与内部 NVRAM 改动之后用最终代码重跑：**21/22（95.45%）**，无 per-case retry；DIR-816L 171.2s 未复现 no-listener，仅漏 `sub_40f700`；sum(case elapsed)=754.3s。非 strict，DIR-615/DIR-816L/Edimax 仍用 support profile |
| 最终代码 6 case 复验（Round 39） | 在 edge coverage、ELF/RPATH 依赖改动之后用最终代码重跑：**21/22（95.45%）**，无 per-case retry；DIR-816L 153.9s、Edimax 589.8s，本轮均未复现 no-listener，仅漏 `sub_40f700`；sum(case elapsed)=801.2s。非 strict，DIR-615/DIR-816L/Edimax 仍用 support profile |
| 全量测试（Round 39 最终） | Windows `Ran 908 tests / OK (skipped=8)`（设置 `MANGO_AC20_BINARY`）；VM 全量 `Ran 908 tests / OK (skipped=2)`（补齐测试映射/plugins/launcher/config.json 后 full discover；Windows-only DPAPI 测试在 Linux skip） |
| tier B 参考板控制 | TinyEMU RV64 真实启动 2/2，三阶段均 verified；两次运行 conditions digest 相同，execution_id 不同 |
| AC15 strict wait 控制 | v4 最终 adapter 在干净副本上 30s/60s 仍在 `wait_port` 失败；cfmd 反复 segv/reboot；无新 accepted/dynamic verdict |
| AC15 NVRAM runtime 注入 | 仅 shim/NVRAM 数据/LD_PRELOAD 为 runtime-assisted；三变体中只有 shim+非空 NVRAM 数据 accepted（1.96s），不是 strict profile-less |
| AC15 自动 runtime asset 修复 | v4 最终 adapter 第 1 轮失败，runtime probe 后确定性注入并第 2 轮 accepted（25.6s，未调用 LLM）；runtime-assisted |
| AC15 runtime-assisted dynamic | 32 records / 8 positive；140/140 请求 identity 收据 verified；truth 32 tested / 8 found（25%，仅上下文）；不是 strict benchmark |
| AC15 完整 local pipeline | 真实 LLM discovery/repair + runtime assets：accepted → dynamic_done；32 records / 1 positive；37 no-listener，0 次重启；runtime-assisted |
| AC15 local pipeline restart fix | local dynamic 循环支持 crash/不可达逐 report 重启；真实 accepted adapter + 32 reports：8 positive、8 次重启均 executed、140/140 identity verified；runtime-assisted |
| AC15 完整 local pipeline（重启修复） | 真实 LLM discovery/repair + runtime assets：3 轮 accepted → dynamic_done；32 records / 12 positive；12 次重启均 executed；224 行请求 219 verified/5 false（同 report 后续 chain）；runtime-assisted |
| AC15 逐 chain 重启修复 | 同一 Round 21 adapter + 32 reports 的动态 A/B：12 positive 不变，19 次重启（12 report + 7 chain）全部 executed/identity verified；238/238 identity true；chain unverified 7→0，no-listener 4→0；runtime-assisted |
| AC15 认证前置请求重放（Round 25） | 同一 v3 accepted adapter + 32 reports：8→12 positive，unverified 28→0，crash 9→18；238/238 identity verified；19 次重启（12 report + 7 chain）；truth 32 tested / 12 found（37.5%，仅上下文）；runtime-assisted，非 strict |
| AC15 缓存 discovery/repair pipeline 回放 | 最终代码执行完整 pipeline：32 records / 12 positive、18 crash、0 unverified；19 次重启；238/238 identity；validator `ok=true`；`network_llm_calls=0`、`replayed_chat_calls=1`；runtime-assisted，非 strict，非 fresh LLM |
| FirmAgent 真实 qemu 多代 corpus | AC15 `formSetCfm` 2048B 真实 seed：base no-crash、36 次尝试（generation 1=32、generation 2=4）、36/36 ok、corpus=2、generation 1 `type:array` 新增 14 PCs；positive=false；runtime-assisted（shim/NVRAM/cfmd），非 strict | 真实 qemu + 认证 pre-requests 下首次完成 multi-generation corpus；非漏洞/精度结论 |
| fwmap 条件等价性：init probe + capture_log | canonical 记录 `init_probe` 四参数、SSH `wrapper_timeout` 及 `dynamic.capture_log_enabled`/`capture_log_path`；runner/pipeline/auto_loop 本地与 SSH 可配置并透传；legacy 缺失或 path 缺失报 unknown；Windows/VM 900 测试通过 | 修复 probe/日志配置未进入 digest 的可比性漏洞；legacy 结果仍需重跑才能 same_verified |
| TinyEMU 参考板产品入口 | `agent.py reference-board` 子命令复用 reference_board runner；真实两次运行均 verified、conditions digest 相同、execution_id 不同；Windows/VM 885 测试通过 | 固定 RISC-V 参考板控制组；不是目标固件 qemu-system tier B，不改变 dynamic verdict/recall |
| FirmCure 内部 NVRAM 生成（负向） | rootfs 默认配置生成 1795 键 NVRAM；host nvram 有 4885 唯一键（交集 789）；cfmd 反复 segv、httpd wait_port 超时 | 内部默认不足以替代 host nvram；AC15 仍为 runtime-assisted |
| FirmCure 内部 NVRAM 生成（Round 35 修正） | rootfs 默认 1797 键 + 3 个合成 MAC 键 = 1800 键；cfmd 0 segv、httpd 监听；全量 32 records / 12 positive，positive 函数与此前结果相同 | host NVRAM 数据复制已消除；仍 runtime-assisted（shim/LD_PRELOAD、合成 MAC、adapter 复用） |
| AC15 corpus seed 搜索 / field-guard coverage positive | 64/200/512/1024/2048B 五个 seed 均 positive=false（generations [1,2]，corpus 2–3）；最终代码 field_guard 在 chain 3/4 均命中 crash positive（1949 PCs，+41，10.0s） | 源字段-only corpus 未找到 positive；field_guard coverage positive 已复验；仍为 runtime-assisted |
| AC15 guard-field / 多字段 corpus positive | 同 seed A/B：guard limit=0 时 36 次尝试、两代、positive=false；limit=8 时 generation 1 第一个 guard-field 候选 crash（1949 PCs，+41，SIGSEGV，5.4s） | runtime-assisted，非 strict；corpus 路径可命中，但与既有 field-guard crash 同类，不是新漏洞发现 |
| FirmAgent edge coverage（Round 37） | 真实 trace：732 PCs / 893 edges；AC15 guard-field corpus base 1918 PCs / 2794 edges，crash 1949 PCs / 2844 edges，+41 PCs / +71 new edges，positive=true，5.4s | edge 是 QEMU trace 连续 PC transition proxy，不是完整 branch table；runtime-assisted，非 strict，不是新漏洞 |
| Firmwell ELF 依赖审计/重放（Round 38） | 纯 Python ELF interpreter/DT_NEEDED 闭包；M32 13 ELF nodes、DIR-615 10 ELF nodes 均 0 missing；受控移库 `/opt/lib/libnvram.so` 后真实 qemu rc 16→加载成功运行，loader 报错消失 | 仅在同一 rootfs 有同名库时生成 symlink，不复制 host 库/不伪造缺失库；不是服务验收或漏洞结论 |
| Firmwell RPATH/RUNPATH + probe 主动重放（Round 39） | 解析 `DT_RPATH`/`DT_RUNPATH`/`$ORIGIN`；真实 M32 13/DIR-615 10 ELF nodes 仍 0 missing；移库 DIR-615 副本的真实 runtime probe 主动生成 `/lib/libnvram.so -> /opt/lib/libnvram.so` symlink，evidence 10 nodes/1 missing/1 replay | 简化 loader 搜索模型，不是完整 dynamic linker；probe 只验证生成步骤，未重新组成 adapter 跑 HTTP acceptance |
| ASUS RT-AX86U Pro strict 动态只读验收（adapter 复用） | 1 dynamic record / 1 positive（`sub_8BCC0`，`dynamic_crash=1`）；control 与 crash 请求 identity 2/2 verified；`service_identity_gate=true`、`runtime_assisted=false`、support/runtime profile 与 auto hints 全关；adapter 复用此前 blind accepted，非 fresh discovery；无 truth |

证据：`docs/2026-12-30-Six-Case-Final-Round25.md`（Round 25；含首次 16/22、
单 case 重跑与第二次连续 21/22）、
`docs/2026-12-29-Six-Case-Regression-Round12.md`（历史 Round 12）和
`docs/2026-12-29-Six-Case-Regression-Strict-Audit.md`（历史基线）。
M32 在历史 Round 12 的初次失败是 rootfs 里留有上一轮 harness 中断的模式
patch（SHA `7cb5…`），从审核过的 `rootfs.clean-restored-20261228` 恢复
`da9265…` 后 rc=0、2/2；Round 25 首轮为 2/2。

## 其他负证据 / 待继续

- **Tenda AC15 strict v4**：干净 rootfs + `libz.so.1` 后 cfmd 可启动并产生
  `/var/cfm_socket`，httpd 日志出现监听 `192.168.0.1`，但 `wait_port` 仍超时，
  cfmd 日志反复 segv/reboot；仍未到 dynamic。见
  `docs/2026-12-29-AC15-Strict-Blind-v4-Clean-Partial.md`。
- **DIR-615 v1 / AC15 v1**：因 VM 磁盘满、0 字节 adapter 写入和旧 result 残留
  无效；后续 DIR-615 的历史 v3 又在审计中因 profile 泄漏撤回。
- **M60 strict v1**：本地 staging rootfs 由 VM tar 重建且需要专门 harness；
  repair 停在 `start_httpd_service` / `reach_authenticated_request`，不计入干净
  结果。
- **R32 strict v1**：本机缺 rootfs，staged discovery 得到 0 文件，未形成固件结论。

## 已证明的通用机制

- 动态阶段的 support profile 禁用、record 审计与 validator 拒绝（本轮修正）；
- staged facts 驱动的 host/bootstrap/adapter discovery、失败驱动 runtime probe 和
  accepted adapter；
- accepted adapter 保持在线时的后置 coverage feedback pass，复用已准备的
  `/etc`、`/webroot`、cfmd socket；
- coverage 在独立 traced service 上 replay 登录 pre-requests；probe bootstrap +
  action login 合并，中间 `auth-required` 可继续到下一步；
- 首轮 dynamic 已有 crash positive 时不被 no-listener retry 覆盖；
- qemu 自动补齐、proc/sys 挂载、report 间服务重启；
- 外部服务已有 cfmd socket 时不再重复启动 cfmd；退出时清理 rootfs 内进程；
- 远端 adapter/result 的 sudo 清理与空写入快速失败；
- 裸 httpd 的 `-h <www> -p <port>` 失败回退；
- 页面 JS 字段、sscanf 形状/控制字符、caller endpoint、MIPS caller 字面量字段
  采集、review 候选动态验证。

## 2026-12-29 foundation 轮（不是新的固件结果）

- 离线 observation bundle 新增 `execution_id`、bundle manifest 摘要、
  host 收据和幂等 attach；重复导入不再覆盖报告，同执行号不同结果会被拒绝。
- 新动态结果新增 `run_conditions` / digest，记录 binary、adapter、qemu、
  服务地址、动态 profile、coverage、auth pre-requests、hints 等条件。
  比较器区分 same_verified / conditions_differ / unknown_conditions。
  AC18 true-strict v1 是旧结果，与自身比较会得到 unknown_conditions，不能
  被新的条件门禁追认成 same_verified。
- 新固件 pipeline 在 discovery 前生成 `rootfs-preflight.json`，检查 0 字节
  库/可执行文件、断符号链接、缺执行位等解包问题。
- 本轮没有新的跨固件 dynamic 结果，也没有重跑 6 case；不能把 foundation
  测试当成固件通用性验收。

详见 `docs/2026-12-29-Firmware-Generality-Foundation-v1.md`。

## 2026-12-29 Firmwell runtime slice 1（仍不是新的固件安全结果）

- 新增 `init_runtime.py`：从 inittab sysinit、rcS、rc.d/procd、primary init
  生成有上限的启动计划，用 AdapterExecutor 逐步执行并观察进程树、监听
  service identity（PID、start time、target binary、SHA）、挂载和 Z/D/T 阻塞；
- runner 验证了清理能力：在 M32 副本执行 init 后，进程和 init 新创建的 12 个
  挂载均被清理；
- AdapterExecutor 的成功/失败结果现在携带 `runtime`，过程级 blocker 已进入
  repair 的 `extract_runtime_blockers` 输入；
- M32 副本在 30 秒窗口内跑出了多进程 init 链但没有目标监听，日志显示 hnat /
  generic netlink / VLAN / 内核能力错误。这是 runtime 环境观测，不是固件
  结论，也不是 strict benchmark 的新结果；
- 第一轮结束时尚未自动接入 AutoRepairLoop；第二轮已补上本地/远程 init
  probe、文件系统快照回滚和 repair prompt 注入，仍没有根因自动修复。详见
  `docs/2026-12-29-Firmwell-Runtime-Engine-Slice1.md`。

## 2026-12-29 init probe 接入 repair loop（仍不是新的固件结果）

- AutoRepairLoop 在 adapter 失败且仍有 repair 轮次时运行一次 Firmwell init
  probe；成功结果压缩进入 repair prompt 与 repair history；
- 本地 probe 用 `run_with_snapshot` 恢复 rootfs，远程 probe 用同一 CLI 的
  `--snapshot` 在 VM 执行；pipeline 结果保留 `init_runtime_probe`；
- `run_conditions` 新增 `init_runtime_probe_enabled`，probe 开关进入条件
  digest；
- M32 副本上验证了 `--snapshot` 路径：12 个挂载释放、rootfs 恢复、无残留
  进程/挂载/临时快照；2 秒 probe 窗口内 2 个进程、0 个监听，仍是环境观测；
- host 通过真实 SSH 调用远程 probe wrapper 成功，远程 JSON 回传与临时文件
  清理均通过；还没有让完整 AutoRepairLoop 在真实失败 adapter 上走完 LLM 修复；
- 6 case 仍来自上一轮证据；本轮改动没有进入 `case_runner` / `auto_loop` 的
  执行路径，因此未重跑。

详见 `docs/2026-12-29-Firmwell-Repair-Probe-Integration.md`。

## 2026-12-29 init probe 目标条件等待

- `InitRuntimeRunner` / `run_with_snapshot` / CLI 支持 port/path 目标条件、
  `any|all`、超时和轮询；wait 结果和最终 snapshot 进入 compact probe；
- AutoRepairLoop 从失败 adapter 的 `wait_port` / `wait_path` /
  `http_request` 推导第一个 readiness 目标，传给本地或远程 init probe；
- repair prompt 明确 `wait.satisfied=false` 只是 probe 窗口未出现目标，不是
  固件安全或失败裁决；
- M32 副本本地与真实 SSH 远程 wrapper 均验证：3 秒 wait 超时、0 listener、
  12 个挂载释放、snapshot 恢复且无残留；
- 本轮仍未产生新的固件 dynamic 结果，未重跑 6 case。

详见 `docs/2026-12-29-Firmwell-Target-Wait.md`。

## 2026-12-29 init probe 结构化 blockers 与运行层边界

- 新增 `init_runtime_blockers`：从 wait、Z/D/T 进程和 init 日志提取
  `kind/resource/evidence/layer/tier_hint/roadblock`，并汇总 tier B 数量；
- user-space blocker 映射到 Greenhouse/FirmCurE 干预目录候选；kernel/driver
  tier B blocker 只输出 `escalate_tier_b`，不允许编造 adapter 修复；
- InitRuntimeRunner 输出 `blockers`、`blocker_summary`、
  `intervention_candidates`，并进入 compact probe 与 repair prompt；
- init probe 的日志捕获从 800 扩到 8000 字符；repair prompt 明确 tier B 是
  运行层边界；
- M32 30 秒副本探针得到 14 条 blocker：8 条 kernel/driver tier B、5 条
  device_or_kernel A_or_B、1 条 wait timeout；生成 GH-13/GH-08 候选和
  `escalate_tier_b`，仍没有新的固件 dynamic 结果；
- 6 case 未重跑；改动未进入 `case_runner` / `auto_loop` 路径。

详见 `docs/2026-12-29-Firmwell-Structured-Blockers.md`。

## 2026-12-29 FirmCurE 式安全设备占位干预

- 新增保守的 `deterministic_init_steps`：只对 `missing_path` 且路径为
  `/dev/mtd*` / `/dev/mf_*` 的 blocker 生成单个 `write_text` 零字节占位，
  跳过已有步骤和 `..` 路径；
- AutoRepairLoop 在首次 init probe 之后、且还留有足够轮次时，先自动尝试这
  一个确定性步骤，不调用 LLM；失败后才允许 LLM 继续修复；
- init probe 会缓存，后续 LLM 轮次仍能看到原 blockers；
- M32 临时副本上的受控 AutoRepairLoop 验证：第 1 轮 acceptance 失败、自动
  插入 `/dev/mf_dev` 占位、第 2 轮复验 accepted，chat 调用为 0；
- 该测试用受控最小 adapter 与重放的真实 blocker，不是完整新固件验收，
  也没有重跑 6 case。

详见 `docs/2026-12-29-FirmCure-Deterministic-Intervention.md`。

## 2026-12-29 fresh listener identity 与真实 init-probe 端到端

- init runtime 的端口 wait 现在默认要求 `fresh_listener`，baseline 中已存在的
  socket 不算目标启动；`matched_listeners` 记录 inode、owner PID、
  start time、target binary 与 binary SHA；
- 在 M32 临时副本上用**真实 init probe + 受控最小 adapter** 跑通
  AutoRepairLoop：首次 acceptance 失败，探针找到 `/dev/mf_dev` 等 blockers，
  自动插入设备占位，第二轮复验 accepted，LLM 调用为 0；
- 真实探针在 30 秒 settle 得到 10 条 blocker：5 条 kernel tier B、5 条
  device_or_kernel A_or_B；仍未出现目标 listener；
- 这仍不是完整固件业务 adapter 与 LLM 修复的端到端证据，也没有新的 strict
  benchmark 结果；6 case 未重跑。

详见 `docs/2026-12-29-FirmCure-Real-Probe-E2E.md`。

## 2026-12-29 expected service identity

- wait 端口条件支持 `expected_binaries` 与 `expected_binary_sha256`；要求 fresh
  listener，并至少有一个 owner 匹配期望路径与 SHA；
- init runtime 从 rootfs 解析 expected binary 路径并计算 SHA；
- new-firmware pipeline 把 target binary 转成 rootfs-absolute path，经
  AutoRepairLoop 与远程 `--wait-binary` 传到 init probe；
- 当前只在 wait 层强制身份，动态 HTTP 请求裁决仍未使用；
- 仍无新的固件结果，6 case 未重跑。

详见 `docs/2026-12-29-Expected-Service-Identity.md`。

## 2026-12-29 动态 session 的 service identity 收据

- `verify_listener_identity` 可用 expected binary path/SHA 检查当前 listener；
- new_firmware 的三个动态入口都在结果中写入 `service_identity`，
  service restart 也记录各自身份观察；
- expected binaries 同时来自 pipeline target binary 与 adapter 的
  `start_process` 绝对 argv；
- 仍然是 session 级证据，不是逐请求/逐 verdict 的强制 gate；没有新的固件
  结果，6 case 未重跑。

详见 `docs/2026-12-29-Dynamic-Service-Identity.md`。

## 2026-12-29 FirmAgent coverage-guided request corpus

- 新增 `request_fuzzer.py`：bounded 多 generation corpus，只有带来新 guest
  PC 的候选进入下一代；全局 tried value 去重，crash 立即停止并标记 positive；
- `dynamic_coverage_feedback` 增加 opt-in `firmagent_candidates` 等参数，
  fuzzer 结果写入 `coverage-feedback.json` 的 `chains[*].firmagent`；
- 新固件 coverage pass 默认给很小的预算（4 candidates / 2 generations /
  6 corpus），旧 auto_loop 默认不变；
- unit tests 覆盖 mutation、generation 2、crash stop、initial_seen 和
  feedback 合并；真实 DIR-615 fixture 的 base coverage 已先 crash，corpus
  阶段被跳过，因此真实 qemu 的多 generation 正例仍未取得；
- 第 9 轮没有接入 LLM taint/PoC；第 10 轮已接入（见下节）。没有新的
  固件结果；6 case 未重跑。

详见 `docs/2026-12-29-FirmAgent-Corpus-Fuzzer.md`。

## 2026-12-29 FirmAgent LLM taint/PoC 接入

- `dynamic_poc_assist` 现在把 `chains[*].firmagent` 的紧凑摘要放入模型
  packet：attempt/corpus 大小、new coverage、operators，以及只在新 PC 或
  crash 时的 attempts；prompt 明确 coverage 只是 reachability proxy；
- CLI `poc-assist` 新增 `--include-taint`，调用现有
  `taint_assist` 做上下文 taint 判断；
- 新固件 pipeline 增加 post-dynamic LLM 阶段：本地直接处理非 positive
  folder；SSH 模式只读复制 `dynamic.json` / `report.json` /
  `coverage-feedback.json` 到 host 后调用模型，不向远端写入或重启服务；
- 结果写 `outdir/firmagent-assist.json` 和每个 folder 的
  `poc-assist.json/md`；`verified` 恒为 `false`，不改 dynamic /
  coverage / run_conditions，也不调用 `verify_for_folder`；
- pipeline CLI 默认启用该阶段，可用 `--no-firmagent-assist` 关闭；默认最多
  2 个 folder × 2 个候选，且共享 repair chat ledger；
- 新单测覆盖 corpus 证据进入 packet、本地 fake-chat 生成+taint、SSH 只读
  复制、以及本地 pipeline 串接。没有真实模型 smoke test（环境缺少
  `MANGO_AGENT_API_KEY`），也没有新的固件 dynamic / strict 结果；
- 6 case 未重跑。

详见 `docs/2026-12-29-FirmAgent-LLM-Taint-PoC.md`。

## 2026-12-29 service identity 请求级 gate

- `ServiceSession` 在每次请求发送前调用 identity verifier；严格模式下只有
  `verified == true` 才允许 socket 请求；
- listener 不匹配或无法确认时返回 `service-identity-failed`，不会变成
  `no-crash`；control/pre-request/retry/DHMAPI 都接入，one-shot/Lua/UDP 在
  严格模式下不会绕过；
- `run_queue` 写每请求 receipt、`service_identity_checks` summary 和
  measurements；new_firmware runner/pipeline 新增 `--service-identity-record`
  与 `--service-identity-gate`；
- `run_conditions` 现在记录 gate/record 开关，开关不同时判定
  `conditions_differ`；
- 真实 `/proc` 对照（Python HTTP 服务，非固件）验证：正确 expected 通过、
  错误 expected 阻断；第 12 轮另在 DIR-615 现有 profile-assisted fixture 上
  取得真实 `/sbin/httpd` listener 与 gate 正例；
- 6 case 已用当前代码重跑：21/22，6 个 rc=0；没有新的 strict profile-less
  结果。

详见 `docs/2026-12-29-Service-Identity-Request-Gate.md`。

## 2026-12-29 DIR-615 真实 listener 与 6 case 重跑

- 用现有 DIR-615 accepted adapter（来自
  `docs/evidence/2026-12-29-dir615-strictblind-v3/`，该结果已因 profile 泄漏
  从 strict benchmark 撤回）在独立 rootfs 副本启动服务；
- listener owner 为 `qemu-mips-static /sbin/httpd`，target binary
  `/sbin/httpd`，SHA256
  `2bc18062ab4555d2523c66f32237eed302655a6ebb7273051bf992e3065ec519`；
- 正确 expected：`verified=true`（2 个 IPv4/IPv6 listener）；错误 expected
  `/bin/false`：`verified=false`；
- 严格 gate 下 GET `/login.asp` 返回 no-crash/HTTP 200 并带 verified 收据；
  错误 expected 返回 `service-identity-failed`；
- 该 fixture 不是新的 strict profile-less 结果，也不是新的漏洞结果；
- 6 case：DIR-615 2/2、R32 3/3、M60 3/3、DIR-816L 5/6（仍漏
  `sub_40f700`）、Edimax 6/6、M32 2/2，合计 **21/22**，6 个 rc=0；
- 本轮没有改代码，只重跑当前代码；全量测试仍为 853/OK。

详见 `docs/2026-12-29-Service-Identity-Request-Gate.md` 和
`docs/2026-12-29-Six-Case-Regression-Round12.md`。

## 2026-12-29 tier B：TinyEMU RV64 参考板

- 下载并校验 TinyEMU 2019-12-21 源码和 RISC-V diskimage 资产，在 VM 用
  gcc 11.4 编译；自编译 emulator SHA 为
  `1e7cb769a5136fe035c220a8098aab79657abca65a6c238de24b9f6078a52c0d`；
- 注意：fwmap 记录的已知 prebuilt SHA 是 `0834b0af…`，本次自编译二进制与
  它不同；receipt 明确记录 `matches_fwmap_known_sha256=false`；
- 新增 `mango/dynamic/reference_board.py`：校验资产 SHA、检查 emulator
  版本、串口驱动 guest、记录 kernel/userspace/http 三阶段、serial 摘要和
  `conditions_sha256`；
- 真实两轮：
  - `a1b2c3d4e5f60718`：verified，probe_finished，3/3；
  - `b1b2c3d4e5f60718`：verified，probe_finished，3/3；
  - conditions digest 均为
    `d9d18a3475c22f78b3e2f6e462467e1089107781bd771f2446ed494cc34e9fa5`；
- 这是固定上游参考板控制组，不是目标固件，也不是漏洞/recall/precision 结果；
- 当时尚未接入 `new_firmware_pipeline` / `agent.py`；后续已通过
  `agent.py reference-board` 接入产品入口（见 2026-12-30 报告）；仍不是目标
  固件的 qemu-system 层；6 case 本轮未重跑。

详见 `docs/2026-12-29-Reference-Board-TinyEMU.md`。

## 2026-12-29 AC15 strict：30s / 60s wait_port 控制

- 用 v4 最终修复 adapter 在干净 rootfs 副本上直接运行 `AdapterExecutor`，
  不调用 LLM、不改源 rootfs；
- 30s：dirs/copy/qemu/cfmd/wait_path/httpd start 全部成功，但 `wait_port`
  失败；httpd 日志末尾出现 `webs: Listening...`，cfmd 约 164MB 日志反复输出
  `cfmd recv segv signals and reboot the system`；
- 60s：仍在 `wait_port` 失败，elapsed 61.41s；失败后扫描
  `process_count=2 / listener_count=0`，httpd 日志为空，cfmd 仍反复 segv；
- 结论：仅放宽 wait timeout 不能解决 AC15；cfmd 设备/NVRAM/runtime 不稳定是
  更可能的阻塞，AC15 仍未 strict accepted，也没有新 dynamic verdict；
- 本轮没有改代码；全量仍为 859/OK，VM 定向 162/OK。

详见 `docs/2026-12-29-AC15-Strict-Wait30-60-Control.md`。

## 2026-12-30 AC15：NVRAM runtime 注入与最小条件

- Round 14 的 30s/60s 负结果之后，直接注入 Tenda NVRAM shim 和非空 NVRAM
  数据，并给 cfmd/httpd 设置 `LD_PRELOAD`；
- 结果：
  - `shim + 非空 NVRAM`：**accepted（1.96s）**，1 个 listener，
    `/bin/httpd` service identity verified；
  - `shim + 空 /dev/nvram`：step_failed（21.33s），cfmd 继续 segv；
  - `shim only`：step_failed（26.44s），cfmd 继续 segv；
- 结论：AC15 的真实阻塞是 NVRAM 运行时数据不完整，不只是 `wait_port` 超时；
  shim 符号和实际 NVRAM 数据都需要；
- 这是 **runtime-assisted**：使用 `data/service-profiles/ac15-httpd.assets`
  下的 Tenda shim（SHA `e31684c8…`）和 142,027 字节 NVRAM 数据
  （SHA `010fb705…`），Round 16 当时没有通过当前 pipeline 自动复现 accepted；
  Round 17 已接入 AutoRepairLoop 的确定性 runtime asset 路径。它不是 strict
  profile-less 或 dynamic verdict；
- 本轮没有改产品代码；全量仍 859/OK，VM 定向 162/OK；6 case 仍是 Round 12
  的 21/22。

详见 `docs/2026-12-30-AC15-NVRAM-Runtime-Assistance.md`。

## 2026-12-30 AC15：FirmCure 确定性 runtime asset 注入

- runtime-probe 支持现有 `nvram` 资产别名（`nvram-clean.bin` 的回退）；
- 新增 `apply_runtime_asset_steps`：只复制 probe 明确的 host assets，并合并
  probe 的 `start_process.env`；
- `AutoRepairLoop` 在失败后、LLM 前尝试一次确定性 runtime asset 注入，成功
  则直接重试，不调用 LLM；
- 真实 AC15：
  - round 1：wait_port 超时；
  - round 2：runtime_asset_intervention 应用 4 项（2 个 copy_host_file +
    cfmd/httpd 两个 LD_PRELOAD env）后 accepted；
  - loop 2 轮，25.6s，`llm_called=false`，service identity verified；
- 这是 runtime-assisted：依赖显式 `MANGO_PROBE_ASSET_ROOTS` 和
  `data/service-profiles/ac15-httpd.assets` 资产；不是 strict profile-less；
  Round 17 当时尚未进入 dynamic verdict；Round 18 已继续运行（见下节）；
- 全量 862/OK（skipped=8），VM 定向 174/OK；6 case 仍是 Round 12 的 21/22。

详见 `docs/2026-12-30-AC15-Runtime-Asset-Intervention.md`。

## 2026-12-30 AC15：runtime-assisted dynamic

- 用 Round 17 的 accepted adapter 对 32 个 static reports 直接运行
  `run_new_firmware_live`；support profile 关闭、coverage feedback 关闭、
  service identity 记录开启、gate 关闭；
- 结果：32 records / 8 positive；动态 verdict 合计 8 crash、29 unverified、
  17 no-crash、0 confirmed；发生 8 次 service restart；
- 140 条请求全部有 `service_identity` 收据且 `verified=true`；
- 以 `data/truth-ac15.json` 作上下文对照：35 truth 中 tested 32、found 8、
  missed 24、untested 3；runtime-assisted recall on tested = 25%；
- 这是 runtime-assisted，不是 strict profile-less；动态 run 的
  `run_conditions` 仍有若干 inputs/runtime 字段 missing，不能判为
  `same_verified`；没有 precision（无负例 truth）；
- 6 case 仍是 Round 12 的 21/22；全量测试仍为 862/OK，VM 定向 174/OK。

详见 `docs/2026-12-30-AC15-Runtime-Assisted-Dynamic.md`。

## 2026-12-30 AC15：完整 local pipeline（真实 LLM + runtime assets）

- 从新的 discovery/composer 开始运行 `run_local_pipeline`，使用真实 DeepSeek
  API（key 通过 stdin 进入环境，不写入文件/日志）；
- support profile/runtime profile/auto hints/coverage/init probe/firmagent
  assist 全部关闭；`MANGO_PROBE_ASSET_ROOTS` 提供 AC15 NVRAM 资产；
- repair 序列：attempt1 失败 → 确定性复制 shim/nvram → attempt2 失败 →
  LLM multi-point repair(actions, probe) → attempt3 失败 → LLM
  multi-point repair(actions) → attempt4 accepted；最终 dynamic_done；
- pipeline metadata：`profile_assisted=false`、`support_profile_used=false`、
  `runtime_profiles_used=0`、`auto_hints_used=false`；但使用了 runtime
  assets，因此整体是 **runtime-assisted**，不是 strict；
- dynamic：32 records / 1 positive（`setSmartPowerManagement`）；
  verdicts 1 crash / 48 unverified / 5 no-crash / 0 confirmed；76 行中
  37 no-listener、11 auth-required、27 no-crash、1 crash；
- 39 条发送请求带 service identity 收据且全部 verified；37 条 no-listener
  没有身份收据；`service_restarts=0`；
- 根因：local `run_new_firmware_with_repair` 的 dynamic 循环没有在 crash 后
  per-report 重启 accepted service（live 路径有），所以服务死亡后后续
  report 全部 no-listener；Round 18 live 路径（8 次重启）得到 8 positive；
- truth 对照仅上下文：32 tested / 1 found；受服务生命周期 bug 影响，不是
  adapter 的真实检测能力；precision null；
- 本轮没有改产品代码；全量仍 862/OK，VM 定向 174/OK；6 case 仍未重跑，
  Round 12 实测 21/22。

详见 `docs/2026-12-30-AC15-Full-Pipeline-Runtime-Assisted.md`。

## 2026-12-30 AC15：local pipeline 动态重启修复

- 修复 `run_new_firmware_with_repair` 的动态循环：从第二个 report 开始，
  若前一 record 含 `dynamic_crash` 或 `_service_reachable` 失败，在下一
  report 前调用 `_restart_accepted_service`；记录 `before_folder` 并重新
  采集 `service_identity`；结果新增 `service_restarts`；与 live 路径一致；
- 自动化：新增 `TestRepairRunnerDynamicLifecycle`；Windows 全量
  `Ran 863 tests / OK (skipped=8)`，VM POSIX 定向 `175 / OK`；
- 真实验证：使用 Round 19 已 accepted 的 adapter（max_rounds=1，不调用 LLM）
  对 32 个 AC15 reports 直接运行 local dynamic：
  - 32 records / 8 positive（`setSmartPowerManagement`、`GetParentControlInfo`、
    `saveParentControlInfo`、`fromDhcpListClient`、`formSetVirtualSer`、
    `fromSetRouteStatic`、`formWifiWpsOOB`、`formExpandDlnaFile`）；
  - 8 次重启全部 `status=executed`、`ok=true`、service identity `verified=true`；
  - 140 行请求：103 no-crash、28 auth-required、8 crash、1 env-broken；
    140/140 请求带 `service_identity` 且全部 `verified=true`；
  - chain verdict：8 crash、29 unverified、17 no-crash、0 confirmed；
  - 与 Round 18 live 路径结果一致；`dynamic_support_profile_enabled=false`；
- 这是 **runtime-assisted**（NVRAM shim/NVRAM 数据资产），不是 strict；
  本轮直接复用 accepted adapter，未重跑 discovery/LLM 修复；truth 对照仍为
  32 tested / 8 found / 25% recall（仅上下文），precision null；
- 6 case 仍未重跑；Round 12 实测 21/22。

详见 `docs/2026-12-30-Local-Pipeline-Restart-Fix.md`。

## 2026-12-30 AC15：完整 local pipeline 重启验证与 runtime 审计（Round 21）

- 用 Round 20 逐 report 重启修复后的代码，从新的 discovery/composer 重新运行
  完整 `run_local_pipeline`；真实 DeepSeek API，key 仅通过 stdin 进入环境；
  support profile/runtime profile/auto hints/coverage/init probe/firmagent
  assist 全部关闭；`MANGO_PROBE_ASSET_ROOTS` 提供 AC15 NVRAM 资产；
- repair：attempt1 失败 → 确定性注入 shim/NVRAM + httpd LD_PRELOAD →
  attempt2 失败 → LLM multi-point repair(actions, probe) → attempt3 accepted
  （32.2s，3 轮）；
- 结果：`dynamic_done`、32 records、**12 positive**、`service_restarts=12`；
  12 次重启均 `status=executed`、identity `verified=true`；pipeline 总耗时
  1380.6s；
- positive：`formSetSpeedWan`、`setSmartPowerManagement`、
  `GetParentControlInfo`、`saveParentControlInfo`、`fromDhcpListClient`、
  `formSetPPTPUserList`、`fromAdvSetLanip`、`formSetVirtualSer`、
  `fromSetRouteStatic`、`addWifiMacFilter`、`formWifiWpsOOB`、
  `formExpandDlnaFile`；
- chain verdict：12 crash、7 unverified、35 no-crash、0 confirmed；224 行请求：
  205 no-crash、12 crash、4 no-listener、3 env-broken；224 行都有 service
  identity 收据，219 verified、5 false；
- 新发现：5 条 `verified=false` 是同一 report 内前一个 chain 崩溃后的后续
  chain（4 no-listener、1 env-broken）；逐 report 重启有效，但同一 report
  内后续 chain 仍没有重启。下一轮需要逐 chain 服务健康检查/重启；
- **runtime 审计**：产品 `pipeline.runtime_assisted=true`，记录
  `runtime_assistance.assets`（shim/NVRAM）和 `env_overrides`（cfmd/httpd
  LD_PRELOAD）；`run_conditions.inputs.runtime_assisted=true`；validator
  `ok=true`、1 条 runtime-assisted warning、`blind_evidence=false`；
  qemu 复制与 PATH/LD_LIBRARY_PATH 不计为 runtime assistance；
- 仍为 **runtime-assisted**，不是 strict；`run_conditions.missing` 仍有
  `runtime.qemu_versions`，不能判为 `same_verified`；
- truth 对照仅上下文：35 truth，tested 32，found 12，missed 20，untested 3，
  recall on tested = 0.375；12 个 positive 均在 truth 内；precision null；
- 测试：Windows `Ran 867 tests / OK (skipped=8)`；VM POSIX 定向 178/OK；
  VM evidence validator 18/OK；6 case 未重跑，最近真实结果仍为 Round 12
  的 21/22。

详见 `docs/2026-12-30-AC15-Full-Pipeline-Restart-Verified.md`。

## 2026-12-30 AC15：逐 chain 服务重启修复（Round 22）

- `dynamic_runner.run_queue` 新增可选 `chain_restart` 回调；在 external service
  模式下，进入某个 chain 前若上一 chain 出现 crash 行或端口不可达（且不是
  env_broken），调用回调并重建 `ServiceSession`；新增
  `chain_service_restarts` 记录；重建失败时保留旧 session 如实报
  no-listener，不退回本地启动服务；
- `new_firmware_runner` 新增 `_chain_restart_callback`：调用
  `_restart_accepted_service`、重新采集 `service_identity`，记录
  `scope=chain`、`before_folder`、`before_chain_index`、`function`；接入
  `run_new_firmware`、`run_new_firmware_with_repair`、`run_new_firmware_live`
  三个入口；report 边界重启记录补充 `scope=report`；
- 自动化：新增 dynamic_runner 外部 chain 回调单测（crash 后重启/不 crash 不
  重启）和 new_firmware_runner wiring 单测；Windows 全量
  `Ran 870 tests / OK (skipped=8)`；VM POSIX 定向 179/OK；VM runner 专项 26/OK；
- 真实 A/B：同一 Round 21 accepted adapter（同一 JSON，规范 SHA-256
  `fb7a72f3…`）、同一 32 个 reports、干净 rootfs，直接运行 local dynamic，
  `max_rounds=1`，不调用 LLM：
  - 32 records / 12 positive（与 Round 21 完全相同）；
  - 19 次重启：12 report + 7 chain，全部 `executed`、`ok=true`、identity
    `verified=true`；
  - 请求行 224→238；crash 12→18、no-crash 205→220、no-listener 4→0、
    env-broken 3→0；
  - identity verified 219→238，false 5→0；
  - chain verdict：crash 12→18、unverified 7→0、no-crash 35→36、
    confirmed 0；
  - 结论：此前被已死服务遮蔽的 7 条 chain 真正执行（6 crash + 1 no-crash）；
    positive record 数未变，未放宽判定；仍是 **runtime-assisted**；
- truth 上下文：35 truth / tested 32 / found 12 / recall 0.375；precision null；
- 本轮是动态 A/B，不是从 discovery 重新调 LLM；仍需用最终代码完整重跑
  AC15 local pipeline；6 case 仍未重跑，最近真实结果仍为 Round 12 的 21/22。

详见 `docs/2026-12-30-AC15-Chain-Restart-Fix.md`。

## 2026-12-30 AC15：认证前置请求重放修复（Round 25）

- 同一 Round 23 v3 accepted adapter 与 32 reports 的直接动态 A/B：
  修复前 8 positive、9 crash、28 unverified、144 行（28 auth-required）；
  修复后 12 positive、18 crash、0 unverified、238 行（220 no-crash + 18 crash）；
- `new_firmware_runner._accepted_auth_pre_requests` 补全 probe preamble 与
  login 后同一 action 的连续 GET，不重放无关配置 POST；adapter JSON 相同
  （规范 SHA-256 `338b7dbf…`）；
- 19 次重启（12 report + 7 chain）全部 executed、identity verified；
  238/238 identity true；elapsed 2669.2s；
- truth 上下文：35 total / 32 tested / 12 found，recall 0.375；precision null；
  仍为 **runtime-assisted**，不是 strict；
- 本轮是从 accepted adapter 直接重放，不是最终代码从 discovery 重跑完整
  AC15 local pipeline。

详见 `docs/evidence/2026-12-30-ac15-auth-replay/ab-comparison.json` 和
`docs/evidence/2026-12-30-ac15-auth-replay/summary.json`。

## 2026-12-30 ASUS RT-AX86U Pro：strict profile-less 动态只读验收（adapter 复用）

- strict 配置：support/runtime profile、auto hints、coverage/init probe/
  firmagent 均关闭，`MANGO_PROBE_ASSET_ROOTS=""`；`service_identity_gate=true`、
  `service_identity_record=true`；无 truth；
- `dynamic_done`：1 record / 1 positive（`sub_8BCC0`），`dynamic_crash=1`，
  0 unverified，6.1s；control `GET /login.cgi` HTTP 200；目标
  `POST /create_sdn_profile.cgi` 的 `input` 64B 触发 SIGSEGV；identity
  2/2 verified（`/usr/sbin/httpd`，SHA-256 `6fc47778…`）；
- 通用入口修复：纯 review 候选可通过 `review_count` 和映射端点进入动态；
  `init_runtime._binary_identity` 支持相对 argv，修复首次 identity=false；
- **adapter 复用**自此前 blind e2e accepted adapter（SHA-256 `c075a6b8…`；
  无 shim、无 `LD_PRELOAD`、无 runtime asset 复制）；DeepSeek 402、本机
  7B/3B composer 失败尝试均在 evidence 中；这不是 fresh discovery →
  accepted → dynamic 完整 pipeline；
- raw validator `ok=true`，但有 `pipeline metadata is missing` 警告；
  1 个 positive 是 discovery verdict，无 truth，不能计算 recall/precision。

详见 `docs/2026-12-30-ASUS-RT-AX86U-Pro-Strict-ReadOnly-Acceptance.md`。

## 2026-12-30 6 case 最终回归（Round 25，非 strict）

- 第一次完整串行 16/22：DIR-615 2/2、R32 3/3、M60 3/3、Edimax 6/6、
  M32 2/2；DIR-816L 0/6 且 dynamic control 全 no-listener；清理后单 case 重跑
  DIR-816L 得 5/6（仅漏 `sub_40f700`），合并 21/22；
- 第二次完整串行（同步最终代码并清理后）：**21/22（95.45%）**，6 个 case
  均在本次首轮完成；DIR-816L 5/6（147.1s），唯一漏报 `sub_40f700`；该轮
  没有 per-case retry；
- M60 → DIR-816L 启动探针：M60 后 host 端口/qemu 干净；DIR-816L 102.1s
  boot 完成、服务存活，首次 no-listener 触发条件尚未复现；首次 flake 继续
  保留披露；
- DIR-615、DIR-816L、Edimax 仍有 support profile，故两次运行都不是 strict
  profile-less；
- Windows 全量 `Ran 908 tests / OK (skipped=8)`；VM 全量
  `Ran 908 tests / OK (skipped=2)`；日志见
  `docs/evidence/2026-12-30-ten-hour-sprint/windows-full-tests-round39.log`、
  `.../vm-full-tests-round39.log`。

详见 `docs/2026-12-30-Six-Case-Final-Round25.md`。

## 2026-12-30 AC15：缓存 discovery/repair 的完整 pipeline 回放

- 用最终代码执行 `run_local_pipeline`：缓存 v3 `discovery.json`；第一次 repair
  chat 返回已记录的 v3 accepted adapter；`network_llm_calls=0`、
  `replayed_chat_calls=1`；这是缓存回放，不是 fresh LLM；
- 首次仅允许确定性 runtime asset 注入的回放失败（`runtime_repair_failed` /
  `budget_exhausted`，27.8s）：确定性注入只给 `/bin/httpd` 加 LD_PRELOAD，而
  accepted adapter 还需要 `/bin/cfmd` 的 LD_PRELOAD；失败尝试保留；
- 最终回放 **`dynamic_done`：32 records / 12 positive；18 crash、0 unverified、
  36 no-crash；238 行中 220 no-crash + 18 crash；238/238 identity verified；
  19 次重启（12 report + 7 chain）全部 executed/identity verified；elapsed
  1566.0s**；
- accepted adapter 与 v3 结构相等，bytes SHA 和规范 SHA（`338b7dbf…`）均相同；
  validator `ok=true`、无错误，唯一 warning 是 runtime-assisted；
- truth 上下文：35 total / 32 tested / 12 found，recall 0.375；precision null；
- 仍为 **runtime-assisted，非 strict**。详见
  `docs/2026-12-30-AC15-Cached-Discovery-Pipeline-Replay.md`。

## 2026-12-30 FirmAgent：真实 qemu 多代 corpus

- 真实 Tenda AC15 `httpd`，`C0179-a0/formSetCfm` chain 3，source
  `funcpara1`，2048B 真实 row；coverage qemu 前启动 `cfmd` + shim/NVRAM
  （`[nvshim] loaded`，`/var/cfm_socket` 就绪），并使用真实 accepted-adapter
  auth pre-requests（`pre_requests_used=true`）；
- 直接调用 `request_fuzzer.fuzz_request`（`max_candidates=64`、
  `max_generations=3`、`max_corpus=8`）：base 1918 PCs no-crash；generation 1
  32 次尝试，`type:array` 达到 1929 PCs、新增 14 PCs，corpus 增至 2；
  generation 2 实际执行 4 次尝试（`duplicate`/`prefix_a`/`suffix_a`/
  `truncate_half`），均无新覆盖；
- 36/36 次尝试 status=ok，positive=false、positive_attempts=[]；elapsed
  86.9s；没有产生新的安全 positive；
- **仍是 runtime-assisted，非 strict**；不是漏洞结论，也不计算 precision。
  此处只证明真实 qemu 上 multi-generation coverage-guided corpus 已执行，
  尚未证明真实 corpus crash/positive 或 LLM taint 闭环；
- DIR-615 负向尝试：带 auth pre-requests 时 coverage base crash；去掉
  pre-requests 后 base no-crash 但 10 个 target/seed 组合都只有 generation 1、
  `new_coverage=0`，没有到达目标 handler；证据保留在
  `docs/evidence/2026-12-30-firmagent-real-corpus/`；
- 详见 `docs/2026-12-30-FirmAgent-Real-MultiGeneration-Corpus.md`。

## 2026-12-30 fwmap 条件等价性：init probe 配置进入 canonical

- `run_conditions` 新增 `init_probe` 段：`timeout`、`settle`、`max_commands`、
  `wait_timeout`；默认值与 `AutoRepairLoop` 当前参数一致（8.0/2.0/8/20.0）；
- 任一字段缺失时进入 `missing_fields`；legacy 结果没有该段时保持
  `unknown_conditions`，不把旧结果误判为同条件；
- `new_firmware_runner.run_new_firmware_with_repair` 与
  `new_firmware_pipeline.run_local_pipeline` 接受并透传四个参数；
  `new_firmware_runner` CLI 暴露 `--init-probe-timeout`、
  `--init-probe-settle`、`--init-probe-max-commands`、
  `--init-probe-wait-timeout`；
- `new_firmware_pipeline` CLI 本地/SSH 模式均支持四个参数；SSH 会把实际值
  写回最终 `run_conditions.canonical.init_probe`，并以独立 wrapper timeout
  （180s）包裹 remote probe；
- 新增测试验证：不同配置 digest 不同且 compare 为 `conditions_differ`；
  显式缺失值进入 missing 且 compare 为 `unknown_conditions`；runner/pipeline
  透传四个值；
- 最终测试 Windows `Ran 908 tests / OK (skipped=8)`、VM
  `Ran 908 tests / OK (skipped=2)`；
- SSH 的 `init_probe.wrapper_timeout` 已作为 SSH-only 字段进入 canonical；
  `capture_log` 当前不是独立可配置参数，未进入 canonical。详见
  `docs/2026-12-30-Conditions-InitProbe-Equivalence.md`。

## 2026-12-30 TinyEMU 参考板接入 agent.py 产品入口

- `agent.py` 新增 `reference-board` 子命令，复用 `reference_board.main()` /
  `run_reference_board()`，在 config 加载前执行；
- 支持 `--temu --assets --out --serial-out --timeout --execution-id
  --expect-emulator-sha256`；
- 真实 VM 两次产品 CLI 运行（`a1b2c3d4` / `a1b2c3d5`）均为 `verified`，
  kernel/userspace/http 三阶段 observed，serial_bytes 均为 823；
  conditions SHA-256 均为
  `d9d18a3475c22f78b3e2f6e462467e1089107781bd771f2446ed494cc34e9fa5`，
  execution_id 不同；
- 仍是固定上游 RISC-V 参考板控制组，不是目标固件 qemu-system tier B，
  不改变任何 dynamic verdict、truth 或 recall/precision；自编译 TinyEMU SHA
  仍不同于 fwmap 已知 prebuilt；
- 详见 `docs/2026-12-30-Reference-Board-Product-Entry.md` 和
  `docs/evidence/2026-12-30-reference-board-entry/`。

## 2026-12-30 FirmCure 内部 NVRAM 生成：负向结果

- 尝试用 `webroot_ro/nvram_default.cfg` + `webroot_ro/default.cfg` 内部生成
  NVRAM：1795 个唯一键（43,670 bytes）；
- host `nvram` asset 有 4,885 个唯一键（142,027 bytes），交集仅 789，
  缺 4,096 个键；rootfs `/bin/nvram`、`/bin/envram` 也没有默认自举命令；
- 实际 acceptance：`write_text /dev/nvram` 成功、cfmd socket 出现，但 cfmd
  反复 `segv signals and reboot`，httpd 最终打印 Listening 前 wait_port 已
  超时；`stage=runtime_failed`、`failed_action=start_http_service`；
- 因此 AC15 当前仍需 host nvram，FirmCure rootfs 内部资源生成未完成，仍是
  runtime-assisted；本轮没有修改产品动态判定；
- 详见 `docs/2026-12-30-FirmCure-Internal-NVRAM-Negative.md` 和
  `docs/evidence/2026-12-30-internal-nvram/`。

## 2026-12-30 AC15 corpus seed 搜索与 field-guard coverage positive

- 在 AC15 `C0179-a0/formSetCfm` 的 64/200/512/1024/2048B 五个真实 row 上跑
  multi-generation corpus：全部 `positive=false`，generations 均为 `[1,2]`，
  attempts 36–38，corpus 2–3；
- 同一 workspace 用最终代码重新运行 `dynamic_coverage_feedback.run_for_folder`：
  chain 3/4 的 base 均为 1918 PCs no-crash，`field_guard`
  `['funcname','funcpara1','funcpara2','msgname','msgtype']` 产生 1949 PCs、
  新增 41 PCs、status=crash、positive=true；耗时 10.0s；
- 这说明 final-code coverage feedback 仍能复现真实 qemu crash positive，但
  positive 来自 field-guard 阶段，不是 multi-generation corpus 阶段；
- runtime-assisted（shim/NVRAM/cfmd），非 strict；没有 LLM taint/PoC 闭环；
- 详见 `docs/2026-12-30-AC15-Corpus-Seed-Search-and-Coverage-Positive.md` 和
  `docs/evidence/2026-12-30-ac15-corpus-search/`。

## 2026-12-30 AC15 guard-field / 多字段 corpus positive（Round 34）

- `request_fuzzer.fuzz_request` 新增可选 `report` / `guard_field_limit`
  （默认 0）；guard 候选由 report-wide `guard_fields.field_candidates` 生成，
  经 `build_candidate_request` 构造；只支持 form/query，缺 report 或不支持
  channel 时 fail-closed；
- attempts、corpus、`positive_attempts` 记录完整 `fields`；guard 候选按
  `(value, fields)` 去重，guard 父节点的下代源值变异使用独立
  `(value, fields)` 去重集，保证多字段可跨代保留；
- `dynamic_coverage_feedback.run_for_folder` 新增
  `firmagent_guard_field_limit=8`，opt-in corpus 分支向 fuzzer 透传 report 和
  limit；
- 真实 AC15 `C0179-a0/formSetCfm` chain 3、2048B 真实 row：
  - `guard_field_limit=0`：base 1918 PCs no-crash、36 次尝试、generations
    `[1,2]`、corpus=2、positive=false、86.5s；
  - `guard_field_limit=8`：generation 1 第一个 guard-field 候选即 crash，
    `funcname=save_list_data` / `msgname=PostMsgToNetctrl` /
    `funcpara1`（2048B）/`funcpara2`/`msgtype`，1949 PCs、+41、exit=-11、
    5.4s、positive=true；
- 这是 runtime-assisted（shim/NVRAM/cfmd）的 guard-field corpus positive，
  不是 strict，也不是新漏洞发现；与 Round 33 `field_guard` 阶段命中同类；
- 新增 3 个 request_fuzzer 测试后当时 Windows/VM 全量为 **888 tests OK**；
  Round 35 为 **894 tests OK**，Round 36 为 **897 tests OK**，Round 37 为
  **900 tests OK**，Round 38 为 **905 tests OK**，Round 39 当前基线为
  **908 tests OK**；
- 详见 `docs/2026-12-30-AC15-Guard-Field-Corpus-Positive.md` 和
  `docs/evidence/2026-12-30-guard-field-corpus/`。

## 2026-12-30 FirmCure 内部 NVRAM 生成：Round 35 修正

- host NVRAM 有 4,885 个唯一键，rootfs 默认配置 union 为 1,797 键；缺失的
  4,096 键中 4,090 个为 `vlan<N>ports`，其余为三个 MAC 键
  （`et0macaddr`、`0:macaddr`、`1:macaddr`）和 `default_nvram`、`mes`、
  `redirect_flag`；
- 真实 qemu-user 变体实验：
  - host NVRAM 对照：cfmd 0 segv、httpd 监听 80；
  - 纯 rootfs 默认、默认 + 全部 VLAN 空占位、默认 + VLAN1 值：cfmd 反复
    segv；
  - 默认 + 三个 MAC 键：cfmd 0 segv、httpd 监听 80；默认 + 三个 MAC +
    `default_nvram` 同样稳定；
  - 只补 `default_nvram`、`mes`、`redirect_flag`（不含 MAC）仍 segv；
  - 结论：三个 MAC 键在当前 AC15 环境中必要且足够，VLAN 占位不是必需；
- 新增 `mango/dynamic/nvram_defaults.py` 从 rootfs 默认配置生成 NUL 分隔
  `key=value`，只对缺失 MAC 使用确定性合成占位，并返回
  `synthetic_keys`/`sources_used`/`sha256` 审计字段；
- `runtime_probe_agent` 在 rootfs 无 `/dev/nvram` 时优先提出紧凑步骤
  `write_nvram_defaults /dev/nvram`，生成失败才回退 host asset；
  `AdapterExecutor` 新增该步骤，真实执行时生成并 fail-closed；
- 真实 runtime probe：`profile_proposed`、9 步、
  `write_nvram_defaults /dev/nvram` 1 次、host nvram asset/copy 均为 0、
  1,800 键；
- 真实 smoke：C0179-a0 `accepted`/`dynamic_done`、1 record、83.6s（helper
  `write_text` 路径）与 83.8s（直接 `write_nvram_defaults` 步骤）；无 host
  nvram/shim copy；
- 真实全量 32-report：`dynamic_done`、32 records、12 positive、36 no-crash /
  18 crash / 0 unverified、19 restarts、service identity verified、1540.6s；
  12 个 positive 函数与此前 AC15 缓存 pipeline 回放逐个相同；
- 仍为 runtime-assisted、非 strict：host shim + LD_PRELOAD、qemu-user、
  复用 accepted adapter；MAC 为合成占位；没有 fresh LLM discovery、truth 或
  precision 结论；
- 新增 6 个测试后当时 Windows/VM 全量为 **894 tests OK**；Round 36 为
  **897 tests OK**，Round 37 为 **900 tests OK**，Round 38 为 **905 tests OK**，
  Round 39 当前基线为 **908 tests OK**；
- 详见 `docs/2026-12-30-AC15-Internal-NVRAM-Generation.md` 和
  `docs/evidence/2026-12-30-internal-nvram-macs/`，键级实验见
  `docs/evidence/2026-12-30-internal-nvram-vlan/`。

## 2026-12-30 Round 36：capture_log 条件闭合与最终代码 6 case 复验

### fwmap：capture_log

- `dynamic_runner.run_queue` 新增 `capture_log`，非空时传给 ServiceSession，
  crash 后重启继续复用；
- `new_firmware_runner` 三种入口、`new_firmware_pipeline` local/SSH、
  `auto_loop` CLI 均支持 `--capture-log`/参数透传；
- `run_conditions.canonical.dynamic` 新增 `capture_log_enabled` 和
  `capture_log_path`；`_missing_fields` 把 enabled 作为必需字段，enabled=true
  但 path 缺失也报 missing；legacy 结果保持 unknown；
- 新增 3 个测试（两个条件测试 + 一个 dynamic 转发测试），并扩展
  runner/pipeline/CLI 测试；Round 36 时 Windows/VM 全量为 **897 tests OK**，
  Round 37 为 **900 tests OK**，Round 38 为 **905 tests OK**，Round 39 当前
  基线为 **908 tests OK**；
- 详见 `docs/2026-12-30-CaptureLog-Condition-Equivalence.md`。

### 最终代码 6 case

- 在 guard-field corpus 与 FirmCure 内部 NVRAM 改动之后，用最终代码无
  per-case retry 重跑 6 case：
  - DIR-615 2/2、R32 3/3、M60 3/3、DIR-816L 5/6、Edimax 6/6、M32 2/2；
  - 总计 **21/22（95.45%）**，仅漏 `sub_40f700`；
  - DIR-816L 171.2s，本轮没有 no-listener；sum(case elapsed)=754.3s，
    wall elapsed=771s；
- 仍非 strict（DIR-615、DIR-816L、Edimax 有 support profile）；历史首次
  DIR-816L no-listener flake 仍未定位根因；
- 证据：`docs/evidence/2026-12-30-six-case-round36/`。

## 2026-12-30 Round 37：FirmAgent edge coverage

- `dynamic_coverage` 新增 `parse_edges`，按 `Trace <n>` 流从真实 QEMU
  `-d exec,nochain` trace 提取连续 guest-PC transition；跳过 self-loop，
  不跨 trace 流；`collect_for_request` 返回 `edges`；
- `request_fuzzer` 维护 `seen_edges`，base/attempt/corpus 记录
  `edges`/`new_edges`/`edge_coverage_total`/`new_edge_coverage`；新 PC 或新
  edge 均可保留 corpus 父节点；
- `dynamic_coverage_feedback` 在 base/field/schema/length 阶段累计 edges 并
  向 fuzzer 传 `initial_edges`；`input_dependency_signal` 增加 edge delta；
- 真实静态 ARM `/bin/true` trace：42,873,201 bytes、680,527 行、732 PCs、
  **893 edges**，解析 2.88s；
- 真实 AC15 `C0179-a0/formSetCfm` guard-field corpus：base 1918 PCs /
  2794 edges；crash attempt 1949 PCs / 2844 edges，新增 41 PCs / 71 edges；
  edge_coverage_total=2865；positive=true，5.4s；
- 这是 QEMU exec trace 的 block-transition 代理，不是完整 branch table/
  compiler edge coverage，也不是 taint proof；与 Round 34 同一真实 crash，
  不是新漏洞或 truth/precision 结论；
- 新增 3 个测试后当时 Windows/VM 全量为 **900 tests OK**；Round 38 为
  **905 tests OK**，Round 39 当前基线为 **908 tests OK**；
- 详见 `docs/2026-12-30-Edge-Coverage-Parser-And-Corpus.md` 与
  `docs/evidence/2026-12-30-edge-coverage/`。

## 2026-12-30 Round 38：Firmwell ELF 依赖审计与内部 symlink replay

- 新增 `mango/dynamic/elf_dependencies.py`：纯 Python 解析 32/64-bit、
  little/big-endian ELF 的 `PT_INTERP` 与 `DT_NEEDED`，递归遍历 rootfs 内
  依赖闭包；标准搜索目录找不到时按 basename 检查 rootfs 内候选；
- `missing_dependency_steps` 只在同一 rootfs 存在同名库时生成 symlink 步骤，
  不复制 host 不同架构库，不伪造缺失库；
- `deterministic_init_steps` 接受 `rootfs`，处理 `missing_loader` 及名称含
  `.so` 的 `missing_path` blocker；`repair_loop` 传入 `rootfs` 并允许一次
  最多 4 个 deterministic init steps；
- 真实 M32 `/usr/bin/httpd` 闭包：13 个 ELF 节点、0 missing、0 unresolved；
  DIR-615 `/sbin/httpd` 闭包：10 个 ELF 节点、0 missing、0 unresolved；
- 受控真实 qemu 重放：把 DIR-615 rootfs 的 `libnvram.so` 移到 `/opt/lib`，
  审计发现 `/lib/libnvram.so` 缺失、alternative `/opt/lib/libnvram.so`；
  应用 symlink 前 qemu rc=16 且报 `can't load library 'libnvram.so'`，应用后
  rc=124（运行到 3s timeout），loader 报错消失；
- 仍不覆盖 RPATH/RUNPATH、ld.so.cache、LD_PRELOAD、dlopen 插件；没有真实
  LLM repair loop 的天然缺库端到端案例；不是服务验收或漏洞结果；
- 新增 5 个测试后当时 Windows/VM 全量为 **905 tests OK**；Round 39 当前
  基线为 **908 tests OK**；
- 详见 `docs/2026-12-30-Firmwell-ELF-Dependency-Replay.md` 与
  `docs/evidence/2026-12-30-firmwell-elf-dependencies/`。

## 2026-12-30 Round 39：RPATH/RUNPATH 与 runtime probe 主动依赖重放

- `elf_dependencies` 解析 `DT_RPATH`/`DT_RUNPATH` 与 `$ORIGIN`/`${ORIGIN}`，
  `audit_rootfs` 先检查动态搜索目录；`inspected`/`missing` 记录
  rpath/runpath/search_dirs；
- 新增 `audit_replay_steps`，把内部可重定位的 missing 条目转为 symlink 步骤；
- `runtime_probe_agent` 在 daemon/server 启动前审计 ELF 依赖闭包，主动把
  symlink replay 加入 profile，并记录 evidence；
- 真实 M32/DIR-615 审计仍为 13/10 ELF nodes、0 missing、0 unresolved；这两个
  真实目标没有 rpath/runpath 条目，RPATH/RUNPATH 行为由合成 ELF 单测覆盖；
- 受控移库 DIR-615 副本的真实 runtime probe：`profile_proposed`、5 步、
  symlink `/lib/libnvram.so -> /opt/lib/libnvram.so`、evidence
  `10 nodes, 1 missing, 1 internal symlink replay steps`、start `/sbin/httpd`；
- 仍不是完整 dynamic linker：没有 `LD_LIBRARY_PATH`、`ld.so.cache`、
  `LD_PRELOAD`、dlopen 插件、符号版本/ABI 校验；RPATH/RUNPATH 采用搜索目录
  集合的简化模型；
- 新增 3 个测试后 Windows/VM 全量均为 **908 tests OK**；
- 详见 `docs/2026-12-30-Firmwell-Runpath-And-Probe-Replay.md` 与
  `docs/evidence/2026-12-30-firmwell-rpath-probe/`。

同一最终代码随后完整串行重跑 6 case（无 per-case retry）：

```text
DIR-615 2/2, R32 3/3, M60 3/3, DIR-816L 5/6,
Edimax 6/6, M32 2/2
总计 21/22（95.45%），仅漏 sub_40f700
DIR-816L 153.9s、Edimax 589.8s，本轮均未复现 no-listener
sum(case elapsed)=801.2s, wall=802s
```

仍非 strict（DIR-615、DIR-816L、Edimax 有 support profile）；历史首次
DIR-816L no-listener flake 仍未定位根因。证据：
`docs/evidence/2026-12-30-six-case-round39/`。

## 仍未完成

- 用当前严格代码重新验证 AC20、DIR-615、DIR-825、M32，恢复或撤回其 strict
  标签；
- true-strict AC18 仍比旧 profile-assisted baseline 少 3 个 truth；这 3 个和
  其余漏报需要继续做通用静态/动态增强；
- 负例 truth 集 → 实际 precision；
- AC15 已用最终代码完成缓存 discovery/repair 的完整 pipeline 回放（32
  records / 12 positive）；仍需在可用模型条件下做 fresh LLM discovery/repair
  重跑，确认同一 12 positive 结果；
- ASUS 的 strict profile-less 动态只读验收已取得（adapter 复用）；仍需在可用
  模型条件下 fresh discovery → accepted → dynamic 完整 pipeline；
- 最终代码 6 case 复验（Round 36 与 Round 39）均为 21/22（无 per-case
  retry，DIR-816L 均未复现 no-listener）；仍需定位历史首次 flake 的根因并
  处理 `sub_40f700` 漏报；
- FirmAgent 真实 multi-generation corpus 已跑通，guard-field corpus 也已在
  真实 AC15 命中 generation 1 positive；仍需源字段-only corpus crash、多代
  guard-field 组合、更广协议变异（JSON/multipart/XML 等）、完整 branch/edge
  table 和 LLM taint/PoC 闭环；
- fwmap conditions 已记录 init probe 四参数、SSH wrapper timeout 与
  `capture_log`；legacy 结果仍需重跑才能 same_verified；
- Firmwell 已增加 ELF interpreter/DT_NEEDED 与 RPATH/RUNPATH 审计、runtime
  probe 主动 replay；仍需 ld.so.cache、dlopen 插件、真正缺失库的处理，以及
  真实 LLM repair loop 端到端案例；
- FirmCure 内部 NVRAM 生成已在 AC15 上成立（默认配置 + 3 个合成 MAC 键，
  全量 32 records / 12 positive，positive 函数与既有结果相同）；仍需扩展到
  其他固件，并保留 shim/LD_PRELOAD 与合成 MAC 的 runtime-assisted 限制；
- M60 等需要专门认证/服务 harness 的固件通用化；
- TinyEMU 参考板已有 `agent.py reference-board` 产品入口；仍需扩展到目标固件
  的 tier B 内核/设备层，并与 fwmap 已知 prebuilt 对齐条件；
- 更多架构的 caller/字段采集和更多完全未分析的固件。
