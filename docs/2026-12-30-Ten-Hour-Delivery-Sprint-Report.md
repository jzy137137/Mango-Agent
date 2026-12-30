# 10 小时交付冲刺：阶段交付报告（2026-12-30）

本报告记录冲刺中**已经落地并有证据的结果**。目标仍在执行中，本报告不把存在
caveat 的结果写成“完全通用”或“fresh discovery 全链路完成”。

## 当前结果

| 项目 | 结果 | 口径 |
|---|---|---|
| AC15 认证前置请求重放修复 | 12 positive、18 crash、0 unverified；238/238 identity verified；19 次重启 | **runtime-assisted，非 strict**；同一 accepted adapter 的 A/B |
| AC15 缓存 discovery/repair 完整 pipeline 回放 | 32 records / 12 positive；18 crash、0 unverified；19 次重启；238/238 identity；1566.0s | 最终代码重新执行确定性 asset 尝试、repair、acceptance、dynamic；`network_llm_calls=0`、`replayed_chat_calls=1`；**runtime-assisted，非 strict，非 fresh LLM** |
| ASUS RT-AX86U Pro 动态只读验收 | 1 dynamic record / 1 positive；control 与 crash 请求 identity 2/2 verified；6.1s | **strict profile-less 动态阶段**；**adapter 复用**此前 blind accepted，不是本轮 fresh discovery |
| ASUS RT-AX86U Pro fresh LLM（Round 40） | 真实 LLM discovery → 1 次 LLM repair → accepted → `dynamic_done`；1 record、`dynamic_unverified=1`、positive=0；repair ledger 1 call / 33,768 tokens；24.6s | **strict profile-less fresh LLM**；无 auto hints/support/runtime profile/init probe/FirmAgent；HTTP 可达性 acceptance，不是已认证会话，不是 truth/漏洞结论 |
| 6 case 最终回归 | 第二次完整串行运行 **21/22（95.45%）**，6 个 case 均在本次首轮完成，仅漏 `sub_40f700`；首次完整运行 16/22 | **非 strict**；首次 DIR-816L 0/6 no-listener，清理后单 case 重跑 5/6；首次 flake 保留披露 |
| 最终代码 6 case 复验（Round 36） | 在 guard-field corpus 与内部 NVRAM 改动后用最终代码重跑：**21/22（95.45%）**，无 per-case retry；DIR-816L 171.2s 未复现 no-listener，仅漏 `sub_40f700` | **非 strict**；DIR-615/DIR-816L/Edimax 仍用 support profile；历史首次 flake 仍未定位 |
| 最终代码 6 case 复验（Round 39） | 在 edge coverage、ELF/RPATH 依赖改动后用最终代码重跑：**21/22（95.45%）**，无 per-case retry；DIR-816L 153.9s、Edimax 589.8s，均未复现 no-listener，仅漏 `sub_40f700` | **非 strict**；DIR-615/DIR-816L/Edimax 仍用 support profile；历史首次 flake 仍未定位 |
| 最终代码 6 case 复验（Round 40） | 两次完整串行：run1 **20/22**（M60 `sub_9af70` 一次 no-crash），run2 **21/22**（仅漏 `sub_40f700`），sum elapsed 903.6s / 1030.7s；M60 单 case 连续 3 次均 3/3 | **非 strict**；两次完整运行与全部重复保留，不以单点重试拼结果；M60 flake 详见回归报告 |
| AC15 最终代码 cached replay（Round 40，重建输入） | `dynamic_done`、validation ok；32 records / 12 positive；18 crash、**2 unverified**、34 no_crash；21 restarts；1623.7s；`network_llm_calls=0` | **runtime-assisted，cached discovery/repair，非 strict/fresh**；reports 用 `ac15-auto-batch-full` 重建，2 unverified 与旧 0 基线不一致，fixture 批次差异尚未闭合，不能声称同输入复现 0 unverified |
| FirmAgent 真实 qemu 多代 corpus | AC15 `formSetCfm` 2048B 真实 seed：base no-crash、36 次尝试（gen1=32、gen2=4）、36/36 ok、corpus=2、gen1 `type:array` 新增 14 PCs；positive=false | **runtime-assisted（shim/NVRAM/cfmd）非 strict**；真实 multi-generation 已跑通，但无新的 crash/positive |
| fwmap 条件等价性 | init probe 四参数、SSH `wrapper_timeout`、`capture_log` 全部进入 canonical；runner/pipeline/auto_loop 本地与 SSH 可配置并透传；`capture_log_enabled`/`capture_log_path` 缺失或 path 缺失报 unknown | 条件可比性缺口闭合；legacy 结果仍需重跑才能 same_verified |
| TinyEMU 参考板产品入口 | `agent.py reference-board` 实跑两次 verified；三阶段 observed；conditions digest `d9d18a34…` 相同、execution_id 不同 | 固定 RISC-V 参考板控制组，不是目标固件 tier B；不改变 dynamic verdict/recall |
| FirmCure 内部 NVRAM 生成（Round 35 修正） | rootfs 默认 1797 键 + 3 个合成 MAC 键 = 1800 键；cfmd 0 segv、httpd 监听；全量 32 records / 12 positive，与既有 AC15 结果逐个函数相同 | **runtime-assisted（shim/LD_PRELOAD），非 strict**；已消除 host NVRAM 数据复制，但 MAC 占位为合成值 |
| AC15 corpus seed 搜索 / field-guard positive | 64/200/512/1024/2048B 五个 seed 全部 positive=false；最终代码 field_guard 在 chain 3/4 命中 crash positive（1949 PCs，+41，10.0s） | 源字段-only corpus 未找到 positive；coverage field-guard positive 已复验；runtime-assisted |
| AC15 guard-field / 多字段 corpus positive | 同 seed A/B：guard limit=0 时 36 次尝试、两代、positive=false；limit=8 时 generation 1 第一个 guard-field 候选 crash（1949 PCs，+41，SIGSEGV，5.4s） | **runtime-assisted，非 strict**；corpus 路径可命中，但与既有 field-guard crash 同类，不是新漏洞发现 |
| FirmAgent edge coverage（Round 37） | 真实 trace：732 PCs / 893 edges；AC15 guard-field corpus：base 1918 PCs / 2794 edges，crash 1949 PCs / 2844 edges，+41 PCs / +71 new edges，positive=true，5.4s | edge 是 QEMU trace 连续 PC transition proxy，不是完整 branch table；runtime-assisted，非 strict，不是新漏洞 |
| Firmwell 依赖感知重放（Round 38） | 纯 Python ELF interpreter/DT_NEEDED 闭包审计；M32 13 ELF nodes/DIR-615 10 ELF nodes 均 0 missing；受控移库 `/opt/lib/libnvram.so` 后真实 qemu rc 16→加载成功运行、loader 报错消失 | 只在同一 rootfs 有同名库时 symlink replay；无 host 库复制；不是服务验收或漏洞结论 |
| Firmwell RPATH/RUNPATH + probe 主动重放（Round 39） | 解析 `DT_RPATH`/`DT_RUNPATH` 与 `$ORIGIN`；真实 M32 13 / DIR-615 10 ELF nodes 仍 0 missing；移库 DIR-615 副本的真实 runtime probe 主动生成 `/lib/libnvram.so -> /opt/lib/libnvram.so` symlink，evidence 10 nodes/1 missing/1 replay | 简化 loader 搜索模型，不是完整 dynamic linker；probe 只验证生成步骤，未重新组成 adapter 跑 HTTP acceptance |
| Firmwell probe profile 端到端执行（Round 40） | 把 Round 39 的 5 步 probe profile 交给 AdapterExecutor 真实执行：symlink → start httpd → wait_port 全部 ok，HTTP GET `/` 返回 **200**、DIR-615 登录页（6131 bytes），0.5s | 受控移库 DIR-615 case rootfs 副本；不是 formal acceptance、不是 strict profile-less、无 LLM repair loop；不是漏洞/truth 结论 |
| 自动化测试 | Windows `Ran 918 tests / OK (skipped=9)`；VM `Ran 918 tests / OK (skipped=3)` | 两台环境全量通过；VM 的 skip 含 Windows-only DPAPI 测试 |

## 1. AC15：认证前置请求重放修复

同一 Round 23 v3 accepted adapter、同一 32 个 reports、干净 rootfs，在直接动态
重放中把认证动作补全为：所有 probe 的 HTTP 请求都作为认证 preamble；login
POST 之后同一 action 内的连续 GET 保留；不重放无关配置 POST。该修复落在
`new_firmware_runner._accepted_auth_pre_requests`，并通过真实 A/B 对照验证。

同一 adapter 的 A/B（adapter JSON 相同，规范 SHA-256
`338b7dbf0506811ddd5cfc2d8e40fabb84d5fe08cc9a1cc21f161ec65fa64a7e`）：

- 修复前（v3 完整 pipeline）：32 records / **8 positive**；9 crash、28
  unverified；144 行中 28 行 auth-required；9 次重启；
- 修复后：32 records / **12 positive**；18 crash、**0 unverified**、36 no-crash；
  238 行中 220 no-crash + 18 crash；**238/238 identity verified**；
- 重启 19 次（12 report + 7 chain），全部 `executed`、`ok=true`、
  identity `verified=true`；elapsed 2669.2s；
- truth 仅作上下文：35 total / 32 tested / 12 found / recall 0.375；
  **precision null**；
- 结论仍是 **runtime-assisted，非 strict**；本轮没有用最终代码从 discovery
  重新跑完整 AC15 local pipeline，重放从 accepted adapter 开始。下游 pipeline
  的缓存 discovery/repair 回放结果见 1b。

证据：`docs/evidence/2026-12-30-ac15-auth-replay/`
（`summary.json`、`ab-comparison.json`、`result.json`、`rows.json`、
`run.log`、`truth-comparison.json`）。

## 1b. AC15：缓存 discovery/repair 的完整 pipeline 回放

当前模型不可用，因此没有重新调用 LLM；本回放用最终代码执行 pipeline 的
repair → accepted → dynamic 及逐 report/逐 chain 生命周期，并明确标注缓存来源：

- discovery 复用 v3 的 `discovery.json`；第一次 repair chat 返回 v3 已记录的
  accepted adapter；`network_llm_calls=0`、`replayed_chat_calls=1`；
- 首次“只允许确定性 runtime asset 注入”的严格回放失败（`runtime_repair_failed` /
  `budget_exhausted`，27.8s）：确定性注入只给 `/bin/httpd` 加 LD_PRELOAD，而
  v3 accepted adapter 还需要 `/bin/cfmd` 的 LD_PRELOAD；失败尝试保留；
- 最终回放：**`dynamic_done`，32 records / 12 positive，18 crash、0 unverified、
  36 no-crash；19 次重启（12 report + 7 chain）全部 executed、identity verified；
  238 行、238/238 identity verified；elapsed 1566.0s**；
- accepted adapter 与 v3 结构相等，bytes SHA 和规范 SHA（`338b7dbf…`）均相同；
  validator `ok=true`、`errors=[]`，唯一 warning 为 runtime-assisted；
- truth 上下文：35 total / 32 tested / 12 found / recall 0.375；precision null；
- 仍为 **runtime-assisted，非 strict**；这不是 fresh LLM discovery/repair，
  fresh 重跑仍需可用模型。完整报告：
  `docs/2026-12-30-AC15-Cached-Discovery-Pipeline-Replay.md`。

## 2. ASUS RT-AX86U Pro：strict profile-less 动态只读验收

目标为新固件 ASUS RT-AX86U Pro，binary `usr/sbin/httpd`，SHA-256
`6fc4777807a68229712aeb3b128660ea03063de8ab0e0a73f0835aa029ad0e0a`；输入
55 份静态报告，无 truth。配置关闭 support profile、runtime profile、auto
hints、coverage/init probe/firmagent，`MANGO_PROBE_ASSET_ROOTS=""`；并启用
`service_identity_gate=true`、`service_identity_record=true`。

结果：

```text
stage = dynamic_done
record_count = 1
positive_count = 1          (sub_8BCC0)
dynamic_crash = 1           SIGSEGV on POST /create_sdn_profile.cgi
dynamic_unverified = 0
elapsed_s = 6.1
runtime_assisted = false
service_identity.verified = true (control 与 crash 请求共 2/2)
```

control 为 `GET /login.cgi` HTTP 200；目标 chain 为
`POST /create_sdn_profile.cgi`，`input` 参数 64B 触发 SIGSEGV。两请求都匹配
`/usr/sbin/httpd` 与同一 SHA-256。场景无 truth，1 个 positive 是 discovery
verdict，不等于已确认可利用漏洞。

**必须保留的 caveat：**

- adapter 复用自 `docs/evidence/2026-12-26-asus-e2e/accepted_adapter.json`
  （SHA-256 `c075a6b8c71d1893fd43ced370148114f241aebf8fa1b3f663c37f876862d0d0`），
  actions 为 `prepare_runtime_dirs`、`copy_qemu_static`、`start_httpd`、
  `authenticated_request`；无 shim、无 `LD_PRELOAD`、无 host runtime asset
  复制；
- 本轮没有取得新的可用 adapter：DeepSeek 返回 `402 Insufficient Balance`；
  本机 7B composer 输入约 24K tokens 超过 8K 上下文且速度过慢；本机 3B 在
  4096 JSON 模式下生成的 adapter 语义无效（lighttpd、169.254.0.1、错误
  `/login`），pipeline 停在 `acceptance_required`。所有失败尝试均保留；
- raw `evidence_validator` 为 `ok=true` 且有 warning
  `pipeline metadata is missing`，因为运行的是直接 runner，不是 local
  pipeline wrapper；strict flags 由 summary 和执行参数记录。

证据与完整报告：`docs/evidence/2026-12-30-asus-strict-acceptance/`、
`docs/2026-12-30-ASUS-RT-AX86U-Pro-Strict-ReadOnly-Acceptance.md`。

## 3. 通用入口与 identity 修复

- 纯 review、无 keep 链的静态候选现在可在有映射端点、可控 source 和
  representative chain 时进入动态验证；ASUS 的 `sub_8BCC0` 因此生成 5 个
  `input` 负载（64/200/512/1024/2048 字节）；
- 修复 `init_runtime._binary_identity` 对相对 `argv[0]` 的误拒绝：binfmt/
  chroot 进程的 `/proc/<pid>/cmdline` 保留 `usr/sbin/httpd` 时，按固件 root
  的 POSIX 规则归一化为 `/usr/sbin/httpd` 再计算二进制 identity；新增 fake
  `/proc` 单测。ASUS 修复前因该问题 identity=false，修复后 gate=true 下
  control/crash 均 verified=true。

## 4. 6 case 最终回归（非 strict）

- 第一次完整串行结果：DIR-615 2/2、R32 3/3、M60 3/3、DIR-816L **0/6**（control
  no-listener，527.7s）、Edimax 6/6、M32 2/2；**16/22**；
- 未改代码，清理残留 mounts/qemu 后单独重跑 DIR-816L，得到 **5/6**（仅漏
  `sub_40f700`），348.6s；
- 同步最终代码并清理后做第二次完整串行运行：**21/22（95.45%）**，6 个 case
  均在本次首轮完成，没有 per-case retry；DIR-615 2/2（21.4s）、R32 3/3
  （20.3s）、M60 3/3（10.4s）、DIR-816L 5/6（147.1s，仅漏
  `sub_40f700`）、Edimax 6/6（523.2s）、M32 2/2（3.6s）；
- M60 → DIR-816L 启动探针显示 M60 结束后端口/qemu 干净，DIR-816L 102.1s
  boot 完成且服务存活；首次 no-listener 触发条件尚未复现。首次 16/22 与
  第二次 21/22 均保留；
- DIR-615、DIR-816L、Edimax 的 record 仍使用 support profile，因此两次运行
  都不是 strict profile-less 结果；
- 报告：`docs/2026-12-30-Six-Case-Final-Round25.md`；证据：
  `docs/evidence/2026-12-30-six-case-final/`。

## 4b. FirmAgent：真实 qemu 多代 corpus

- 真实 AC15 `C0179-a0/formSetCfm` chain 3、2048B 真实 row；coverage qemu 前
  启动 cfmd + shim/NVRAM（`[nvshim] loaded`，`/var/cfm_socket` 就绪），使用
  accepted-adapter auth pre-requests（`pre_requests_used=true`）；
- 直接调用 `request_fuzzer.fuzz_request`：base 1918 PCs no-crash；generation 1
  32 次尝试，`type:array` 1929 PCs（新增 14 PCs），corpus 增至 2；
  generation 2 实际执行 4 次尝试；总 36 次尝试全部 status=ok，positive=false；
- 这补齐了“真实 qemu 非 crash base 完成 multi-generation corpus”的历史缺口；
  仍是 runtime-assisted、非 strict，且没有产生 crash/positive 或 precision
  结论；
- DIR-615 负向尝试与 AC15 成功证据保留在
  `docs/evidence/2026-12-30-firmagent-real-corpus/`；详见
  `docs/2026-12-30-FirmAgent-Real-MultiGeneration-Corpus.md`。

## 4c. fwmap 条件等价性：init probe 配置进入 canonical

- `run_conditions` 新增 `init_probe.{timeout,settle,max_commands,wait_timeout}`，
  默认值 8.0/2.0/8/20.0，与 `AutoRepairLoop` 一致；显式缺失或 legacy 结果进入
  missing/unknown，不伪造相同；
- `new_firmware_runner.run_new_firmware_with_repair` 和
  `run_local_pipeline` 透传四个参数，`new_firmware_runner` CLI 新增对应参数；
  `new_firmware_pipeline` CLI local/SSH 均支持四个参数，SSH 结果覆盖为实际
  canonical 值；remote helper 新增 `--timeout` 透传，wrapper timeout 保留 180s；
- 新增测试覆盖 digest 差异、missing/unknown、runner/pipeline 透传、local/SSH
  CLI 与 SSH conditions；Round 32 时 Windows 与 VM 全量均为 885 tests OK，
  Round 34 为 888，Round 35 为 894，Round 36 为 897，Round 37 为 900，
  Round 38 为 905，Round 39 当前基线为 908；
- SSH `wrapper_timeout` 已作为 SSH-only 字段进入 canonical；`capture_log` 已在
  Round 36 作为独立配置进入 canonical；详见
  `docs/2026-12-30-Conditions-InitProbe-Equivalence.md` 与
  `docs/2026-12-30-CaptureLog-Condition-Equivalence.md`。

## 4d. TinyEMU 参考板接入 agent.py 产品入口

- `agent.py` 新增 `reference-board` 子命令，复用
  `reference_board.main()` / `run_reference_board()`，在 config 读取前执行；
- 真实 VM 两次产品 CLI 运行（`a1b2c3d4` / `a1b2c3d5`）均为 `verified`，
  kernel/userspace/http 三阶段 observed，serial_bytes 均为 823；
  conditions digest 相同（`d9d18a34…`），execution_id 不同；
- 仍是固定上游 RISC-V 参考板控制组，不是目标固件 tier B，不改变 dynamic
  verdict、truth 或 recall/precision；自编译 TinyEMU SHA 仍不同于 fwmap
  已知 prebuilt；
- 详见 `docs/2026-12-30-Reference-Board-Product-Entry.md` 与
  `docs/evidence/2026-12-30-reference-board-entry/`。

## 4e. FirmCure 内部 NVRAM 生成：负向结果

- 由 `webroot_ro/nvram_default.cfg` + `webroot_ro/default.cfg` 内部生成
  1795 键 NVRAM；host nvram 有 4885 个唯一键（交集 789，缺 4096）；
- rootfs `/bin/nvram`、`/bin/envram` 只有 get/set/show/commit/dump，无默认
  自举命令；
- 实际 adapter acceptance：`write_text /dev/nvram` 成功，但 cfmd 反复 segv，
  httpd wait_port 超时，`stage=runtime_failed`；因此无法只靠默认配置启动
  AC15 服务，host nvram 仍是必需的 runtime-assisted 资产；
- 详见 `docs/2026-12-30-FirmCure-Internal-NVRAM-Negative.md` 与
  `docs/evidence/2026-12-30-internal-nvram/`。

## 4f. AC15 corpus seed 搜索与 field-guard coverage positive

- 在 AC15 `C0179-a0/formSetCfm` 的 64/200/512/1024/2048B 五个真实 row 上跑
  multi-generation corpus：全部 `positive=false`，generations 均为 `[1,2]`，
  attempts 36–38，corpus 2–3；
- 最终代码运行 `dynamic_coverage_feedback.run_for_folder`：chain 3/4 base
  1918 PCs no-crash，`field_guard` 命中 crash positive（1949 PCs，+41，
  status=crash，10.0s）；
- 因此“真实 qemu multi-generation corpus 可执行”与“coverage field-guard
  positive 可复现”成立，但源字段-only corpus 尚无 positive，LLM taint/PoC 也
  仍未接入；
- 详见 `docs/2026-12-30-AC15-Corpus-Seed-Search-and-Coverage-Positive.md` 与
  `docs/evidence/2026-12-30-ac15-corpus-search/`。

## 4g. AC15 guard-field / 多字段 corpus positive

- `request_fuzzer.fuzz_request` 新增默认关闭的 `guard_field_limit` / `report`
  支持；guard 候选来自 report-wide `guard_fields.field_candidates`，经
  `build_candidate_request` 构造，attempts/corpus 记录完整 `fields`；只支持
  form/query，缺 report 或不支持 channel 时 fail-closed；
- guard 候选按 `(value, fields)` 去重，guard 父节点的下代源值变异使用独立
  的 `(value, fields)` 去重集，确保多字段能保留到下一代；
- `dynamic_coverage_feedback.run_for_folder` 新增
  `firmagent_guard_field_limit=8`，并在 opt-in corpus 分支把 report 和 limit
  透传给 fuzzer；
- 真实 AC15 `C0179-a0/formSetCfm` chain 3、2048B no-crash row 的 A/B：
  - `guard_field_limit=0`：36 次尝试、generations `[1,2]`、corpus=2、
    positive=false、1932 seen PCs、86.5s；
  - `guard_field_limit=8`：generation 1 第一个 guard-field 候选即 crash，
    `funcname=save_list_data` / `msgname=PostMsgToNetctrl` 等 5 字段，
    1949 PCs、+41、exit=-11、5.4s、positive=true；
- 该 positive 与 Round 33 `field_guard` 阶段命中同类，不是新漏洞；是
  **generation 1 guard-field corpus positive**，不是源字段-only 多代 positive；
- runtime-assisted（shim/NVRAM/cfmd），非 strict，非 fresh LLM；详见
  `docs/2026-12-30-AC15-Guard-Field-Corpus-Positive.md` 与
  `docs/evidence/2026-12-30-guard-field-corpus/`。

## 4h. FirmCure 内部 NVRAM 生成：Round 32 负结果被修正

- host NVRAM 4,885 个唯一键；rootfs 默认配置 union 1,797 键；缺失的 4,096
  键中 4,090 个是 `vlan<N>ports`，另有 3 个 MAC 键和 `default_nvram`、`mes`、
  `redirect_flag`；
- 真实变体实验：仅补 VLAN 占位或那三个非 MAC 配置键仍 segv；**只补
  `et0macaddr`、`0:macaddr`、`1:macaddr` 三个确定性合成 MAC** 即 cfmd 0
  segv、httpd 监听 80；VLAN 占位并非必需；
- 新增 `mango/dynamic/nvram_defaults.py`：从
  `webroot_ro/nvram_default.cfg` + `default.cfg` 生成 NUL 分隔 NVRAM，仅对
  缺失 MAC 使用合成占位，保留 synthetic 元数据；`runtime_probe_agent` 优先
  提出紧凑步骤 `write_nvram_defaults`，`AdapterExecutor` 在真实执行时生成并
  fail-closed；
- 真实 probe：`profile_proposed`、9 步、`write_nvram_defaults /dev/nvram` 1
  次、host nvram asset/copy 均为 0、1,800 键；
- 真实 smoke：C0179-a0 `accepted`、`dynamic_done`、1 record、83.6s（helper
  write_text 路径）与 83.8s（直接 `write_nvram_defaults` 步骤），无 host
  nvram/shim copy；
- 真实全量 32-report：`dynamic_done`、32 records、12 positive、36 no-crash /
  18 crash / 0 unverified、19 restarts、service identity verified、1540.6s；
  12 个 positive 函数与此前 AC15 缓存 pipeline 回放逐个相同；
- 仍为 **runtime-assisted，非 strict**：host shim + LD_PRELOAD、qemu-user、
  复用 accepted adapter；三个 MAC 是合成占位，不是真实设备 MAC；没有 fresh
  LLM discovery/truth/precision；
- 详见 `docs/2026-12-30-AC15-Internal-NVRAM-Generation.md` 与
  `docs/evidence/2026-12-30-internal-nvram-macs/`。

## 4i. fwmap 条件等价性：`capture_log` 闭合

- `dynamic_runner.run_queue` 新增 `capture_log`，非空时传给 ServiceSession；
- `new_firmware_runner` 三种入口（普通 / staged / assume-live）和
  `new_firmware_pipeline` local/SSH 均支持 `capture_log`，CLI 新增
  `--capture-log`；`auto_loop` CLI 也透传；
- canonical 新增 `dynamic.capture_log_enabled`、`dynamic.capture_log_path`；
  缺字段或 `enabled=true` 但 path 缺失都报告 missing/unknown；
- legacy 结果不会自动补全，仍为 unknown；
- 新增 3 个条件/动态转发测试；Windows 与 VM 全量均为 **897 tests OK**；
- 详见 `docs/2026-12-30-CaptureLog-Condition-Equivalence.md`。

## 4j. 最终代码 6 case 复验

- 在 guard-field corpus 与 FirmCure 内部 NVRAM 生成改动之后，用当前最终代码
  无 per-case retry 完整串行重跑 6 case：
  - DIR-615 2/2、R32 3/3、M60 3/3、DIR-816L 5/6、Edimax 6/6、M32 2/2；
  - 总计 **21/22（95.45%）**，仅漏 `sub_40f700`；
  - DIR-816L 171.2s，本轮未复现首次 no-listener flake；
  - sum(case elapsed)=754.3s，wall elapsed=771s；
- 仍非 strict：DIR-615、DIR-816L、Edimax 依赖 support profile；历史首轮
  flake 仍未定位根因；
- 证据：`docs/evidence/2026-12-30-six-case-round36/`。

## 4k. FirmAgent edge coverage

- `dynamic_coverage` 新增 `parse_edges`，按 `Trace <n>` 流从真实 QEMU
  `-d exec,nochain` trace 提取连续 PC 转换，跳过 self-loop；
- `request_fuzzer` 维护 `seen_edges`，base/attempt/corpus 记录 `edges`、
  `new_edges`、`edge_coverage_total`、`new_edge_coverage`；新 PC **或**新 edge
  都可保留 corpus 父节点；
- `dynamic_coverage_feedback` 在 base/field/schema/length 阶段累计 edges，
  并把 `initial_edges` 传给 corpus fuzzer；input-dependency 信号记录 edge delta；
- 真实静态 ARM `/bin/true` trace：42,873,201 bytes、680,527 行、732 PCs、
  **893 edges**，解析 2.88s；
- 真实 AC15 `C0179-a0/formSetCfm` guard-field corpus：base 1918 PCs /
  2794 edges；crash attempt 1949 PCs / 2844 edges，`new_pcs=41`、
  `new_edges=71`；`edge_coverage_total=2865`，positive=true，5.4s；
- 该 crash 与 Round 34 是同一真实 crash，edge 增量是额外 coverage 证据，
  不是新漏洞、truth 或 precision 结论；
- 新增 3 个 edge 测试后 Windows/VM 全量均为 **900 tests OK**；
- 详见 `docs/2026-12-30-Edge-Coverage-Parser-And-Corpus.md` 与
  `docs/evidence/2026-12-30-edge-coverage/`。

## 4l. Firmwell ELF 依赖审计与内部 symlink replay

- 新增 `mango/dynamic/elf_dependencies.py`：纯 Python 解析 32/64-bit、
  little/big-endian ELF 的 `PT_INTERP`/`DT_NEEDED`，递归审计 rootfs 内
  依赖闭包；标准搜索路径找不到时按 basename 查 rootfs 内候选；
- 新增 `missing_dependency_steps`：只在同一 rootfs 找到同名库时生成
  `symlink` 步骤，不复制 host 库、不伪造缺失库；
- `deterministic_init_steps` 接受 `rootfs`，处理 `missing_loader` 与名称含
  `.so` 的 `missing_path` blocker；`repair_loop` 传入 `rootfs` 并允许一次
  最多 4 个 deterministic init steps；
- 真实 M32 `/usr/bin/httpd`：13 个 ELF 节点、0 missing、0 unresolved；
  真实 DIR-615 `/sbin/httpd`：10 个 ELF 节点、0 missing、0 unresolved；
- 受控重放：把 DIR-615 rootfs 的 `libnvram.so` 移到 `/opt/lib`，审计发现
  `/lib/libnvram.so` 缺失且有 `/opt/lib/libnvram.so` 替代；生成 symlink 后，
  qemu-mips 真实 `/sbin/httpd` 从 `rc=16`/`can't load library` 变为加载后
  正常运行到 3s timeout（`rc=124`），loader 报错消失；
- 仍不是完整依赖图：不覆盖 RPATH/RUNPATH、ld.so.cache、LD_PRELOAD、dlopen
  插件；没有真实 LLM repair loop 的天然缺库端到端案例；
- 新增 5 个测试后 Windows/VM 全量均为 **905 tests OK**；
- 详见 `docs/2026-12-30-Firmwell-ELF-Dependency-Replay.md` 与
  `docs/evidence/2026-12-30-firmwell-elf-dependencies/`。

## 4m. Firmwell RPATH/RUNPATH 与 runtime probe 主动依赖重放

- `elf_dependencies` 解析 `DT_RPATH`/`DT_RUNPATH`（tag 15/29），支持
  `$ORIGIN`/`${ORIGIN}` 展开；`audit_rootfs` 在通用库目录之前检查动态
  搜索目录，并在 inspected/missing 中保留 rpath/runpath/search_dirs；
- 新增 `audit_replay_steps`，把审计中可内部重定位的 missing 条目转成
  symlink 步骤；
- `runtime_probe_agent` 在 daemon/server 启动前审计 server + daemon 的 ELF
  依赖闭包，主动把 symlink replay 步骤加入 profile，并在 evidence 记录
  nodes/missing/replay/unresolved；
- 真实 M32/DIR-615 审计仍为 13/10 ELF nodes、0 missing、0 unresolved；这两个
  真实目标没有 rpath/runpath 条目，rpath/runpath 行为由合成 ELF 单测覆盖；
- 受控移库 DIR-615 副本的真实 runtime probe：`profile_proposed`、5 步、
  symlink `/lib/libnvram.so -> /opt/lib/libnvram.so`、evidence
  `10 nodes, 1 missing, 1 internal symlink replay steps`、start `/sbin/httpd`；
- 仍不是完整 dynamic linker：没有 `LD_LIBRARY_PATH`、`ld.so.cache`、
  `LD_PRELOAD`、dlopen 插件、符号版本/ABI 校验；RPATH/RUNPATH 采用搜索目录
  集合的简化模型；
- 新增 3 个测试后 Windows/VM 全量均为 **908 tests OK**；
- 详见 `docs/2026-12-30-Firmwell-Runpath-And-Probe-Replay.md` 与
  `docs/evidence/2026-12-30-firmwell-rpath-probe/`。

## 4n. 当前最终代码 6 case 复验（Round 39）

- 在 edge coverage、Firmwell ELF/RPATH 依赖改动之后，用当前最终代码再次完整
  串行重跑 6 case（无 per-case retry）：
  - DIR-615 2/2、R32 3/3、M60 3/3、DIR-816L 5/6、Edimax 6/6、M32 2/2；
  - 总计 **21/22（95.45%）**，仅漏 `sub_40f700`；
  - DIR-816L 153.9s、Edimax 589.8s，本轮均未复现 no-listener；
  - sum(case elapsed)=801.2s，wall elapsed=802s；
- 仍非 strict：DIR-615、DIR-816L、Edimax 仍使用 support profile；历史首次
  DIR-816L no-listener flake 仍未定位根因；
- 证据：`docs/evidence/2026-12-30-six-case-round39/`。

## 4o. Firmwell probe profile 端到端执行

- 在临时 DIR-615 rootfs 副本（既有 case rootfs，非全新镜像）中把
  `/lib/libnvram.so` 移到 `/opt/lib/libnvram.so`；
- 真实 runtime probe 生成 5 步 profile：`ensure_dummy_interface br0
  192.168.0.50/24`、symlink、start `/sbin/httpd`、wait_port 80、GET `/`；
- 把 `probe_steps` 作为 action 交给真实 `AdapterExecutor` 执行：
  - `status=executed`，0.5s，`failed_action=null`；
  - symlink、start_process、wait_port、http_request 全部 ok；
  - HTTP GET 返回 **200**，body 6131 bytes，标题
    `D-LINK CORPORATION, INC | WIRELESS ROUTER | LOGIN`，含登录表单；
- 这证明 probe 生成的依赖 symlink replay 不只是文本计划，而是能经真实
  qemu/chroot 启动服务并返回真实 HTTP 响应；
- **不是 formal acceptance**：没有 acceptance 断言、认证请求、service
  identity gate/record 或 adapter 语义验收；rootfs 是已有 case rootfs 副本，
  不是 strict profile-less；不是漏洞或 truth/precision 结论；
- Firmwell probe profile 本身没有修改生产代码；Round 40 后续的真实 fresh
  LLM 修复引入了通用生产代码改动，最终测试基线为 **918 tests OK**；
- 详见 `docs/2026-12-30-Firmwell-Probe-Profile-EndToEnd.md` 与
  `docs/evidence/2026-12-30-firmwell-probe-exec/`。

## 4p. ASUS fresh LLM accepted → dynamic_done（Round 40）

- 用真实 `deepseek/deepseek-v4.1-flash` 在干净 ASUS RT-AX86U Pro 3.0.0.6
  rootfs 上执行 **fresh fact extraction → adapter compose → LLM repair →
  accepted → dynamic**；没有复用此前 `accepted_adapter.json`；
- 严格 flags：`use_support_profile=false`、`use_runtime_profiles=false`、
  `auto_hints_enabled=false`、`coverage_feedback=false`、
  `init_runtime_probe=false`、`firmagent_assist=false`、
  `service_identity_gate=false`、`truth_supplied=false`；runtime assets 为空；
- 第 11 次真实 LLM 尝试成功：
  - 24.6s；discovery proposal 为本轮新生成；
  - repair loop `accepted`、rounds=2；repair ledger **1 call / 33,768
    tokens**（prompt 32,863、completion 905、reasoning 0、8.0s）；
  - proposal 到 accepted 的真实修复包括：无效 `src_profiles` 改为
    `src=/usr/bin/qemu-arm-static`；增加 `br1 192.168.1.1/24`；把
    `/sbin/rc` 启动改为直接 `/usr/sbin/httpd`；等待与请求 host 改为
    `192.168.1.1`；保留已观察到的 `POST /login_v2.cgi`；
  - accepted acceptance 为 `http_last_status=200`；目标明确声明是
    **reachability, not authenticated access**，没有伪造登录凭据；
  - 动态：1 report `8bcc0`/`sub_8BCC0`，`dynamic_ran=true`；
    `dynamic_unverified=1`、confirmed/crash/no_crash=0、positive=0；
  - service identity `verified=true`（`/usr/sbin/httpd`，监听 0.0.0.0:80）；
- 这是**全新 LLM discovery/repair 产生的 strict profile-less accepted →
  dynamic_done**；不是 Round 30 的 adapter 复用结果，也不是认证会话、truth
  recall/precision 或漏洞确认；仅单个 ASUS report，不代表多固件泛化；
- 过程中修复的通用问题：
  - `runtime_agent` / `OnlineChatClient` 代理与 provider User-Agent；
    `OnlineChatClient` 按 POSIX/Windows 选 curl 并透传 `llm_options`；
  - `DiscoveryWorkspace` rootfs-aware 符号链接解析；
  - 登录候选从“文件名以 login 开头”扩大为“文件名含 login”，使
    `Main_Login.asp` 的观察表单 action `login_v2.cgi` 进入 composer prompt；
  - HTTP path 规范化（无前导 `/` 的模型输出在 adapter 校验收为根相对）；
  - composer 输出截断时扩大预算重试；无静态凭据/运行时 nonce 时不虚构认证；
  - repair 输出非法/缺失字段时重试并反馈；拒绝丢弃已成功的核心
    service-start/readiness/http-request 步骤；继承初始 acceptance；
  - 真实 HTTP 请求触发服务进程崩溃时给出通用“保持启动、修改请求面”诊断；
  - 失败结果保留 repair trace，httpd 参数 fallback 不覆盖其他 service start；
- 证据：`docs/evidence/2026-12-30-asus-fresh-llm/`（`attempt-11-*` 为成功
  运行，`attempt-1..10-*` 为失败轨迹）；
- 详细报告：`docs/2026-12-30-ASUS-RT-AX86U-Pro-Fresh-LLM-Accepted-Dynamic.md`。

## 4q. Round 40 最终代码回归（6 case + AC15）

- 6 case 两次完整串行运行：
  - run1 20/22：M60 `sub_9af70` 为 no-crash；其余五 case 与 Round 39 相同；
  - run2 21/22：M60 恢复 3/3，仍只漏 DIR-816L `sub_40f700`；
  - M60 `m60_harness` 未在 Round 40 修改；单 case 连续三次均 3/3，Round 39
    则观察到 prefix=6 时服务崩溃；保留全部结果，不隐藏 flake；
- AC15 最终代码 cached replay（使用重建的 32 reports）：
  - `stage=dynamic_done`、validation ok；32 records / 12 positive；
  - verdicts：18 crash、2 unverified、34 no_crash；
  - restarts 21（report 14、chain 7）；elapsed 1623.7s；
  - unverified 为 C0054 `formSetSambaConf`、C0061 `formSetFirewallCfg`，
    都在 pre-request 序列前无共享 service session；
  - 旧 cached 基线为 0 unverified、19 restarts、238 identity rows；本轮重建
    使用 `ac15-auto-batch-full/reports` 得到 228 rows。该批次 C0054/C0061
    的 report.json hash 与 `ac15-auto-batch-work` 不同，因此无法把 2 个
    unverified 归因为代码回归，也不能声称已同输入复现 0 unverified；
  - 改用 `ac15-auto-batch-work/reports` 的附加重跑已取消，未产生结果；
- 证据：`docs/evidence/2026-12-30-six-case-round40/`、
  `docs/evidence/2026-12-30-ac15-cached-discovery-pipeline-round40/`；
- 详细报告：`docs/2026-12-30-Final-Code-Regression-Round40.md`。

## 5. 测试与关键提交

- Windows 全量：`Ran 918 tests / OK (skipped=9)`；
- VM 全量：`Ran 918 tests / OK (skipped=3)`（Round 26 补齐 VM 测试资产后为
  880；Round 28 新增两个 conditions 测试后为 882；Round 29 新增 CLI 测试后为
  884；Round 31 新增参考板入口测试后为 885；Round 34 新增 3 个 guard-field
  corpus 测试后为 888；Round 35 新增 6 个内部 NVRAM / 步骤测试后为 894；
  Round 36 新增 3 个 capture_log 测试后为 897；Round 37 新增 3 个 edge
  coverage 测试后为 900；Round 38 新增 5 个 ELF 依赖测试后为 905；Round 39
  新增 3 个 RPATH/probe 测试后为 908；Round 40 新增 10 个 LLM/代理/
  discovery/repair 回归测试后为 918）；
  Windows-only DPAPI 测试在非 Windows 平台显式 skip；
- 日志：`docs/evidence/2026-12-30-ten-hour-sprint/windows-full-tests-round40.log`、
  `.../vm-full-tests-round40.log`（Round 39 与历史 round26–38、`vm-final-tests.log` 保留）；
- 冲刺期间关键提交（截至本报告生成前）：
  - `4ee37b9` fix: restart accepted service in local dynamic loop
  - `3df823a` feat: verify AC15 full pipeline and audit runtime assistance
  - `0c6efae` fix: restart external service between dynamic chains
  - `49a19f5` feat: unlock review-only dynamic candidates and accepted auth replay
  - `dc66cfe` feat: detect rootfs-root qemu for run conditions
  - `8e24df2` test: record uninterrupted six-case 21/22 and DIR816L flake probe
  - `384912b` test: add cached-discovery AC15 pipeline replay harness
  - `8b8d744` test: run full VM suite with Windows-only credential skip
  - `28dd204` test: record real AC15 multi-generation FirmAgent corpus
  - `a3ed877` fix: record init probe settings in run conditions
  - `f937448` feat: forward init probe settings through pipeline CLI
  - `04a0a1e` fix: forward init probe settings in SSH pipeline
  - `522afe3` feat: expose TinyEMU reference board via agent CLI
  - `00421d2` test: record AC15 corpus seed search and field-guard positive
  - `160fa0c` feat: add guard-field corpus mutations and record AC15 positive
  - `d7d2d2e` feat: generate rootfs NVRAM defaults and verify AC15 full run
  - `ba31373` feat: close capture_log condition gap and rerun final six cases
  - `1d2bc5e` feat: add QEMU edge coverage to corpus feedback
  - `11e7b80` feat: add rootfs ELF dependency audit and symlink replay
  - `f5bdcf1` feat: add RPATH dependency probe replay and rerun final six cases
  - Round 26/27 的测试、FirmAgent corpus 脚本、报告与证据随本报告一并提交；
    Round 28/29/30 的条件等价性改动、Round 31 的参考板入口与 Round 32 的
    FirmCure 负向证据随本报告一并提交；Round 33 的 seed 搜索/coverage 复验
    与 Round 34 的 guard-field corpus 改动随本报告一并提交；Round 35 的
    内部 NVRAM 生成与全量验证随本报告一并提交；Round 36 的 `capture_log`
    条件闭合与最终代码 6 case 复验随本报告一并提交；Round 37 的 edge
    coverage 解析与真实 AC15 验证随本报告一并提交；Round 38 的 Firmwell
    ELF 依赖审计与内部 symlink replay 随本报告一并提交；Round 39 的 RPATH/
    RUNPATH 与 runtime probe 主动依赖重放随本报告一并提交；Round 40 的
    probe profile 端到端执行证据、真实 LLM 客户端/修复通用性改动与 ASUS
    fresh LLM accepted→dynamic 证据随本报告一并提交。

## 仍待完成

- ASUS 已取得真实 **fresh LLM discovery → repair → accepted →
  dynamic_done** strict profile-less 结果（1 dynamic_unverified、0 positive）；
  仍需扩展到其他新固件、重复运行并取得实际 dynamic positive，不能把单机
  可达性 acceptance 当作泛化/漏洞结论；
- AC15 在重建输入上的 Round 40 cached replay 仍为 32 records / 12 positive、
  validation ok，但出现 2 个 pre-request session unverified（旧基线 0）和
  21 restarts（旧基线 19）；reports fixture 批次差异尚未用同输入重跑闭合，
  不能把它写成 clean 0 unverified 最终代码闭环；仍需保留原始 reports
  fixture 后重跑，并另行做 fresh LLM discovery/repair 确认同一 12 positive；
- 最终代码 6 case 复验（Round 36/39/40）第二次完整运行均为 21/22；Round 40
  run1 为 20/22（M60 `sub_9af70` 波动），三次 M60 重复与 run2 均 3/3；仍需
  定位 M60 前缀枚举 flake 根因，并继续处理 `sub_40f700` 漏报；
- FirmAgent guard-field corpus 已在真实 AC15 命中 generation 1 positive；
  edge coverage 已补齐真实 trace 解析与 corpus 保留；仍需源字段-only
  corpus crash、多代 guard-field 组合、协议变异扩展、完整 edge table 与
  LLM taint/PoC 闭环；
- fwmap conditions 已记录 init probe 四参数、SSH wrapper timeout 与
  `capture_log`；legacy 结果仍需新代码重跑才能 same_verified；
- Firmwell 已增加 ELF interpreter/DT_NEEDED + RPATH/RUNPATH 审计、runtime
  probe 主动 replay，并在受控 DIR-615 副本上端到端执行 probe profile 得到
  HTTP 200 登录页；仍需 formal acceptance、ld.so.cache、dlopen 插件、真正
  缺失库处理，以及真实 LLM repair loop 的天然缺库端到端案例；
- FirmCure 内部 NVRAM 生成已在 AC15 上成立（默认配置 + 3 个合成 MAC 键，
  全量 32 records / 12 positive）；仍需扩展到其他固件，并如实保留 shim/
  LD_PRELOAD 与合成 MAC 的 runtime-assisted 限制；
- 负例 truth 集与 precision；AC20/DIR-615/DIR-825/M32 的 strict 重新验证；
  M60 等认证/服务 harness 通用化；TinyEMU 参考板已有产品入口，但仍需扩展到
  目标固件 tier B 内核/设备层并与 fwmap prebuilt 对齐条件；更多架构
  caller/字段采集和完全未分析固件。

结构化摘要：`docs/evidence/2026-12-30-ten-hour-sprint/summary.json`。
