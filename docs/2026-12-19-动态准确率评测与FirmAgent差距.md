# 动态准确率首测与 FirmAgent 差距（2026-12-19）

## 1. 评测器与口径

新增 `mango/evaluation/truth_dynamic.py`（`python -X utf8 -m mango.evaluation.truth_dynamic`），
用于读取 `dynamic.json`，按函数汇总链级 verdict，再与 `data/truth-ac15.json` 的
35 个 CVE-named 真值函数比较。`--overlay` 可把第二轮（补全静态模板后）的结果按
`chain_index` 合并进 baseline。

- **动态阳性**：该函数至少一条链是 `dynamic_crash` 或 `dynamic_confirmed`。
- **已测真值函数召回** = 有动态阳性的已测真值函数 / 有动态结果的 truth 函数。
- **全 35 真值的观测命中占比** = 有动态阳性的 truth 函数 / 35。尚未跑的 truth
  函数不假装成“阴性”，所以这不是完整召回率。
- 现阶段**没有 precision / accuracy**：`truth-ac15` 只有“CVE 点名的函数”这一层
  正例标签，没有负例，也没有“某条链应不应该触发”的链级真值。因此评测器把
  precision/accuracy 明确输出为 `null`，并保留原因。

## 2. AC15 现有 15 函数的结果

| 口径 | baseline（静态模板预算 3） | 补全模板后（预算 6） |
|---|---:|---:|
| 已测函数 | 15 | 15 |
| 已测 truth 函数 | 15/35 | 15/35 |
| 有动态阳性的函数 | 5 | 6 |
| 已测真值函数的动态召回 | **33.3%**（5/15） | **40.0%**（6/15） |
| 全 35 truth 的观测命中占比 | 14.3% | 17.1% |
| 命令执行确认的函数 | 1 | 1 |
| 至少一条崩溃链的函数 | 4 | 5 |
| 链级 verdict | confirmed 2 / crash 5 / no_crash 11 | confirmed 2 / crash 7 / no_crash 9 |
| precision / accuracy | 无法估计 | 无法估计 |

补模板后新增有阳性的函数为 `formSetFirewallCfg`（`formWifiBasicSet` 原本已由另一条
链崩过，所以函数数只从 5 增至 6）。当前阳性函数：
`addWifiMacFilter`、`form_fast_setting_wifi_set`、`formSetFirewallCfg`、
`formSetIptv`、`formWifiBasicSet`、`fromNatStaticSetting`。

数字来自：
[baseline](evidence/2026-12-19-dynamic-truth/truth-dynamic-baseline.json) /
[expanded](evidence/2026-12-19-dynamic-truth/truth-dynamic-expanded.json)。
注意：这 15 个是上游选择过的 truth 正例，不是随机样本；因此上面的 40% 只能说明
这一批已测函数的动态检出率，不能外推成完整 AC15 召回率。

## 3. FirmAgent 的 91% 是什么口径

FirmAgent Table IV 在 **14 个固件样本、200 个 alert、182 个人工/实机确认的真实
漏洞**上得到 **precision=91%**。这是 alert→真实漏洞的 precision，不是 recall。
论文没有给出同一口径的 recall 数值。论文另有 91.8% 是自动生成 PoC 的有效率，
94.2% 是 fuzzing 找到的 source point 占人工确认 source 的比例，二者也不是 recall。
所以它不能和上面的 40% 直接相减比较。


## 4. 逐项差距（按 FirmAgent 论文结构）

| 环节 | FirmAgent | Mango 当前 | 差距/影响 |
|---|---|---|---|
| 静态前处理 | IDA 提取 handler、参数关键词字典、sink 范围和到 sink 的距离 | 有 handler/chain/sink 静态报告；但当前 35 个 truth 静态报告里只有 15 个函数有可用 HTTP endpoint，恰好也是已动态测的 15 个 | 其余 20 个无法进入动态执行：17 个有 dynamic_queue 但无 endpoint，3 个连 queue 都没有 |
| 隐藏 URI / source 点 | 字典 + fuzzing 覆盖隐藏 URI 和参数 | 主要依赖页面/JS 映射和少量静态来源 | **当前最大覆盖缺口**：不是“请求没崩”，而是请求很可能没到对应 handler |
| 运行时污点 | 自研插桩 QEMU 收集污点传播、间接调用信息 | gdb 断点记录 handler/source/sink wrapper 是否命中；没有运行时污点流 | 不能区分真实 data-flow 与被其他 handler 触发的公共 getter；`source_reached` 单独不能证明这条链被走到 |
| 覆盖面反馈 | 用 QEMU 覆盖率/trace 和到 sink 的距离做 greybox fuzzing | 固定 6 个静态模板 + 可选 LLM 候选；没有覆盖率反馈，也没有变异循环 | 只能发现模板恰好能触发的漏洞；AC15 从 5→6 个阳性函数就说明了模板预算的敏感度 |
| LLM taint / PoC | LLM 参与污点传播、约束补全、PoC 生成；报告 91.8% PoC 有效率 | 可选 `poc-assist` 只对 no_crash 链提出 1–3 个候选并做隔离验证；live 小样本 3 链 7 候选全 no-crash | 还没接入 taint 校验、约束求解或覆盖反馈，也不是主要召回来源 |
| 评测 | 14 固件、200 alert、人工确认、precision 91% | 15/35 truth 函数；全是正例，无负样本、无逐链真值、无人工确认协议 | 只能报“已测 truth 子集召回”，不能报严格 precision/accuracy |

## 5. 刚验证的一个关键差距：endpoint 不到 handler

从 `mango-sync/runs/study-bench/ac15-truth35-regression/runs` 的 35 份静态报告看：

- 32/35 有 `dynamic_queue`，共 54 条链；
- 只有 15 个函数有真实 endpoint（而且正好就是之前动态测的 15 个）；
- 另外 20 个中，17 个有 queue（例如 `formSetCfm`），3 个没有 queue。

对 `formSetCfm` 用默认兜底路径 `/goform/formSetCfm` 试了一发动态并做 gdb 可达性：

- HTTP 返回 200，`dynamic_no_crash`（2 条链）；
- gdb 断点：handler **0** 次，公共 source getter 命中；`handler_reached=false`。
- 即 `/goform/formSetCfm` 并不是它的 handler 路径，这次 no-crash 是**假阴性**。

这一条证明了：下一阶段优先要补的不是“多放几个 BOF 模板”，而是 FirmAgent 的
**隐藏 URI/参数字典发现 + 端点确认**；否则跑满 35 个函数也会把“没路由到 handler”
误记成 no-crash。日志：[pilot reachability log](evidence/2026-12-19-dynamic-truth/pilot_C0179_formSetCfm_reachability.log)。

## 6. 下一轮计划

1. 对 truth35 的 17 个“有 queue、无 endpoint”函数做路由发现：从二进制字符串、
   页面/JS 字典和 handler 注册表产生候选路径；用三对照 + gdb handler 命中确认，
   把真实 endpoint 写回后跑动态验证。
2. 建负例集合（非 CVE 函数、明确的非漏洞 handler）和人工确认协议；只有有了负例和
   链级/函数级真值，才能把 precision/accuracy 作为正式指标。
3. 在能稳定到 handler 的前提下，按论文加入基本块覆盖率/trace 和覆盖反馈变异
   （先做小规模，不直接引入自定义 QEMU 插件）。
4. 将 LLM 候选接入约束/字段补全，并纳入统一预算，避免 LLM 候选成为额外收益来源。

## 7. 第二轮：候选 endpoint + gdb handler 确认（2026-12-19 继续）

对 16 个“有 queue、无 endpoint”的函数，先使用页面/JS 扫描结果、fwmap endpoint
清单和 handler 名称 token 匹配生成 27 条候选路径，再用 `probe_request` 对
**每个候选路径下 handler 地址断点是否命中** 做确认。结果：**14 个函数找到真实
endpoint**（27 条候选里 14 条命中，命中一次就确认该路径派发到目标 handler；
`formSetCfm` 除 handler 外 source 也命中）。

确认到的路径包括 `formSetCfm -> /goform/setcfm`、`formSetVirtualSer ->
/goform/SetVirtualServerCfg`、`setSchedWifi -> /goform/openSchedWifi`、
`setSmartPowerManagement -> /goform/PowerSaveSet` 等；完整对照见
[endpoint-discovery.json](evidence/2026-12-19-dynamic-truth/endpoint-discovery.json)。
把确认后的 endpoint 写回副本，再以 `max_payloads=6` 跑动态验证，新增 14 个已测
函数（24 条链）：

- 新增动态结果：**8 条链 crash、16 条 no-crash**；
- 新增有动态阳性的函数 5 个：`formSetPPTPUserList`、`formSetVirtualSer`、
  `fromAdvSetLanip`、`fromSetRouteStatic`、`setSmartPowerManagement`；
- 与之前的 15 个函数合并：**29/35 个 truth 函数已测，42 条链，
  dynamic_crash=15、dynamic_confirmed=2、dynamic_no_crash=25**；
- 函数级有动态阳性证据 **11/29 = 37.9%**（其中命令执行确认 1 个、崩溃 10 个）；
- 全 35 truth 的已命中占比 **11/35 = 31.4%**（仍未测完 6 个）。

这使已测 truth 函数从 15 增加到 29，有阳性证据的函数从 6 增加到 11。注意
新增 14 个函数的子集阳性率是 5/14=35.7%，和之前 6/15=40% 不矛盾，不能只挑
更高的数字报。precision/accuracy 仍然是 `null`，原因不变。

合并后的评测：[truth-dynamic-combined-29.json](evidence/2026-12-19-dynamic-truth/truth-dynamic-combined-29.json)；
14 个函数的动态结果摘要：[discovered14-batch-summary.json](evidence/2026-12-19-dynamic-truth/discovered14-batch-summary.json)。

仍未进入动态的 6 个 truth 函数：

- 有 queue 但猜测 endpoint 没命中：`formWifiWpsStart`、`formSetQosBand`、
  `R7WebsSecurityHandler`；
- 没有 dynamic queue：`formQuickIndex`、`formSetSafeWanWebMan`、`fromWizardHandle`。

候选生成 + gdb 确认已固化为 `mango/dynamic/endpoint_discovery.py`：
`candidate_paths()` 做 token 排名和 handler 名称变体，`discover_for_folder()` 逐个
用 gdb handler 断点确认并可选写回 endpoints；CLI 是
`agent.py endpoint-discover <run_dir> --scan|--candidate ... [--apply]`。
在真实 VM 上用新模块复测了 `formSetCfm`：错误路径
`/goform/formSetCfm` 的 handler 命中 0 次，正确路径 `/goform/setcfm` 命中 1 次，
`--apply` 只写入确认的路径（日志：
[endpoint_discovery_module_vm.log](evidence/2026-12-19-dynamic-truth/endpoint_discovery_module_vm.log)）。
新增 3 个 endpoint-discovery 单元测试；全量回归 **299 tests OK（2 skipped）**。

## 8. 覆盖反馈前置：QEMU exec trace（2026-12-19 继续）

实现 `mango/dynamic/dynamic_coverage.py`：被 `-d exec,nochain` 的输出中提取 guest PC
集合（`parse_pcs`）、构造带 `-dfilter` 的 chroot qemu 命令（`coverage_command`），
以及对一个请求启动、发送并回收 trace（`collect_for_request`）。
实测 AC15 `httpd` 的 filter 取 `0x8000..0xefce0`（可执行 LOAD 段）。因为 QEMU 的
`-dfilter` 语法是 `start..end`，不是 `start-end`（后者报 Invalid range）。

在 `formSetCfm` 的正确 endpoint `/goform/setcfm` 上对 `funcpara1` 做了小规模覆盖试验：

- 64/200/512/1024 字节 A 和 `1`/`0`/`A`/`save_list_data` 都只覆盖 **1844** 个唯一 PC；
- **2048 字节 A** 覆盖 **1847** 个唯一 PC，新增 3 个基本块入口。

这说明 QEMU 覆盖信号可获取、可区分候选，并且 `2048B` 确实走到了不同路径；但本
试验没有发现新崩溃，也不会改变任何 verdict。该 helper 是下一步覆盖反馈变异的
基础。试验日志：
[coverage_trial_formSetCfm.log](evidence/2026-12-19-dynamic-truth/coverage_trial_formSetCfm.log)。
新增 2 个 coverage 单元测试；全量回归 **301 tests OK（2 skipped）**。

## 9. 静态 guard 字段提示找回 formSetCfm（2026-12-19 继续）

`formSetCfm` 在正确 endpoint 下仍为 no_crash，原因是动态请求只发了
`funcpara1`。静态 guard 显示 `funcname == "save_list_data"` 才会调用
`sub_4EC58(funcpara1, funcpara2, 0x7E)`，里面才会走到 `sprintf(s, "%s.list%d", ...)`；
而 `funcname` 等字段不在该 sink 链自己的 guard 里，必须汇总同一函数的所有
flow chain guard 才能看到。

按此发送完整字段 `funcname=save_list_data`、`funcpara2=AAAAA`，`funcpara1`
分别为 64/200/512/1024/2048 字节 A：

- 64B：no-crash
- **200/512/1024/2048B：crash SIGSEGV / exit -11**

新增 `mango/dynamic/guard_fields.py`：从多个 flow chain 汇总 `sub_2BA8C` 字段名、
`strcmp` 字符串字面量，并枚举有界 field candidate；用汇总后的候选复测
`save_list_data` 仍 crash，而 `LoadDhcpService` / `changelanip` 分支 no-crash。
证据：[guard_fields_probe_formSetCfm.log](evidence/2026-12-19-dynamic-truth/guard_fields_probe_formSetCfm.log)、
[guard_fields_candidate_probe_formSetCfm.log](evidence/2026-12-19-dynamic-truth/guard_fields_candidate_probe_formSetCfm.log)。

如果把这一函数级新阳性计入，29 个已测 truth 函数中有阳性的将从 11 变为 **12/29 =
41.4%**，全 35 truth 命中占比变为 12/35=34.3%。但这份 guard-field 证据还没有
接入 `dynamic_runner` 的自动 verdict 流程，因此 `truth-dynamic-combined-29.json`
保持原样；目前只能作为补充发现。这说明单发 source 参数是另一个真实假阴性来源，
也对应 FirmAgent 用参数关键词字典/守卫条件来补全输入的做法。

## 10. 批量 guard 字段补齐与补充召回（2026-12-19 继续）

新增 `mango/dynamic/dynamic_guard_probe.py` 与 CLI
`agent.py guard-probe <run_dir>`：对 `dynamic_no_crash` / `dynamic_unverified`
链，用 report 全体 flow chain 汇总出的字段候选重打，每个候选使用
`poc_build.payloads()` 的载荷长度，并按真实隔离请求结果记录
`guard-probe.json`。它不修改 `dynamic.json` 的原 verdict。

对 29 个已测 truth 函数中剩余的 **18 个 no-crash 函数** 批跑，共 **89 次尝试**，
新发现 2 个函数阳性：

- `formSetCfm`：chain 3/4 在 200B 补齐字段后 crash（4 次尝试/链）；
- `formSetSpeedWan`：补充 `ucloud_enable` / `password` 字段后，`speed_dir`
  64/200/512/1024B 仍 no-crash，**2048B crash SIGSEGV**。

按 `truth-dynamic-combined-29-guard-probe.json` 的补充口径重算：
**13/29 = 44.8% 已测 truth 子集有动态阳性**（1 个命令执行确认 + 12 个崩溃），
全 35 truth 已命中占比 **13/35 = 37.1%**；42 条链为
`dynamic_crash=18, dynamic_confirmed=2, dynamic_no_crash=22`。

注意：主文件 `truth-dynamic-combined-29.json` 仍是旧口径 11/29（37.9%），
因为 guard-probe 单独写文件、不覆盖 `dynamic.json`；上面的 13/29 是已带明确
`Guard-probe supplement` 注记的补充评测 JSON。precision/accuracy 仍为 null。
批量结果与两个阳性详情：
[guard-probe-batch-summary.json](evidence/2026-12-19-dynamic-truth/guard-probe-batch-summary.json)、
[formSetSpeedWan_guard-probe.json](evidence/2026-12-19-dynamic-truth/formSetSpeedWan_guard-probe.json)、
[truth-dynamic-combined-29-guard-probe.json](evidence/2026-12-19-dynamic-truth/truth-dynamic-combined-29-guard-probe.json)。

## 11. 覆盖反馈暴露 post-response 崩溃窗口缺陷（2026-12-19 继续）

实现 `mango/dynamic/dynamic_coverage_feedback.py`（CLI `agent.py coverage-feedback`）：
从最长 no-crash BOF 请求开始，收集 QEMU exec 覆盖，只在长度 2x 扩展带来新的
guest PC 时继续，最多到 16KB；结果写 `coverage-feedback.json`，不改原 verdict。

在 guard-probe 后剩余的 16 个 no-crash 函数上批跑（13 个 BOF 函数、34 个覆盖步骤）。
覆盖 pass 用 `exit=-11` 标出了 **5 个函数的 6 条链**：
`fromAddressNat[4]`、`fromSetSysTime[0]`、`fromDhcpListClient[1]`、
`saveParentControlInfo[5]`、`formExpandDlnaFile[0,5]`。

但用正常 `dynamic_runner` 复测却仍是 no-crash。进一步用 `ServiceSession` 单独检查
`formExpandDlnaFile[0]`：`session.request()` 已经返回 no-crash 和 HTTP 200，
随后 `session.proc.poll()` 已变成 **-11**。根因是 `ServiceSession.request()` 原来
只在「响应为空」时等 0.6 秒再 poll；响应一返回就立即判 no-crash，会漏掉响应后
才退出的延迟 SIGSEGV。日志：
[verify_delayed_crash_vm.log](evidence/2026-12-19-dynamic-truth/verify_delayed_crash_vm.log)。

修复：`ServiceSession.request()` 在拿到任何响应后也等待最多 0.6 秒让进程退出再
判定，新增一个延迟 -11 的回归测试。用修复后的 runner 重跑：

- 5 个 flagged 函数中 **4 个确认成为新阳性**（5 条链）：
  `fromAddressNat`、`fromSetSysTime`、`fromDhcpListClient`、`formExpandDlnaFile`；
- `saveParentControlInfo[5]` 在正常 runner 下没有复现，**不计入**；
- 其余 12 个 no-crash 函数也用修复后 runner 重新跑过，没有新阳性。

按「动态-only」口径：**15/29 = 51.7%** 已测 truth 有阳性
（42 链：crash=20、confirmed=2、no_crash=20）。
再叠加 guard-probe 的 formSetCfm 和 formSetSpeedWan 两项，补充口径为
**17/29 = 58.6%**，全 35 truth 已命中 **17/35 = 48.6%**
（42 链：crash=23、confirmed=2、no_crash=17）；precision/accuracy 仍为 null。
证据：
[coverage-feedback-batch-summary.json](evidence/2026-12-19-dynamic-truth/coverage-feedback-batch-summary.json)、
[rerun_delayed_crash_funcs_vm.log](evidence/2026-12-19-dynamic-truth/rerun_delayed_crash_funcs_vm.log)、
[truth-dynamic-combined-29-final.json](evidence/2026-12-19-dynamic-truth/truth-dynamic-combined-29-final.json)。

## 12. R7WebsSecurityHandler 经 auth 回调端点进入动态（2026-12-19 继续）

`R7WebsSecurityHandler` 是 auth 回调而非普通页面 handler。fwmap endpoint_list
中有 14 个 endpoint 的 refs 指向它；选择其中 8 个路径做 gdb handler/hits 确认，5 个
路径命中：`/goform/GetUSBStatus`、`/goform/WifiApScan`、`/goform/ate`、
`/goform/getWanParameters`、`/goform/telnet`。使用 `/goform/GetUSBStatus`
写回 `report.json` 后再跑双链动态（第一次运行恰遇 control no-listener，重跑后
control=no-crash）：两链都是 no_crash。因此 truth 已测从 29 增到 **30/35**。

最终补充口径：**17/30 = 56.7%** 已测 truth 子集有阳性（动态-only 15/30 =
50.0%）；全 35 truth 已命中 **17/35 = 48.6%**。44 条已测链的 verdict 为
`dynamic_crash=23, dynamic_confirmed=2, dynamic_no_crash=19`，precision/accuracy
仍为 null。

剩余 5 个未进入动态的 truth 函数：`formWifiWpsStart`（`/goform/WifiWpsStart`
即使后加页面 JS 的 `action=wps` 仍 handler 0）、`formSetQosBand`（无 endpoint
候选命中）、`formQuickIndex`、`formSetSafeWanWebMan`、`fromWizardHandle`
（后三个没有 dynamic_queue）。日志：
[try_r7_endpoints_vm.log](evidence/2026-12-19-dynamic-truth/try_r7_endpoints_vm.log)、
[run_r7_dynamic_vm.log](evidence/2026-12-19-dynamic-truth/run_r7_dynamic_vm.log)、
[truth-dynamic-combined-30-final.json](evidence/2026-12-19-dynamic-truth/truth-dynamic-combined-30-final.json)。
