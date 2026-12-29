# 新固件动态工具：长期通用化计划

日期：2026-12-28  
目标：从“有 profile/hints 才能跑”走向“未见固件也能自己探测、修复并给可核查 dynamic verdict”。

> **2026-12-29 严格口径审计更正**：本页历史段落把 pipeline metadata 的
> `blind_evidence=true` 当作 strict profile-less，这是不成立的。
> `--no-support-profile` 当时未传到动态阶段，`auto_loop` 仍按 binary SHA 匹配
> support profile。审计结果：AC20 v33 的 14/14 个 auto-loop 使用
> `ac20-httpd`，DIR-615 v3 的 2/2 使用 `dlink-dir615c2-303`，AC18 v3 的 36/36
> 使用 `tenda-ac18-httpd`；这些均从 strict benchmark 撤回。DIR-825 v14 / M32 v1
> 的 auto-loop `profile=null`，但结果缺动态审计字段，正式 strict 标签待重验。
> 当前唯一通过新动态审计的有效 strict 是 AC18 true-strict v1：36 records /
> 21 positive，truth tp 19/32 = 0.5938（另有 2 个 unlabeled），precision null。
> 详见 `docs/2026-12-29-Strict-Profile-Audit-Correction.md` 与
> `docs/2026-12-29-AC18-TrueStrict-v1.md`。

## 0. 当前基线（必须保持，不许回退）

- 全量测试：`Ran 782 tests / OK (skipped=4)`（strict 审计修复后；设置
  `MANGO_AC20_BINARY` 运行 MIPS harvester 检查；未设置时 skipped=5）
- 6 case 回归：21/22 = 95.5%（2026-12-29 strict 审计和动态修复后的当前代码
  完整重跑，6 个 `case_runner` 全部 rc=0，见
  `docs/2026-12-29-Six-Case-Regression-Strict-Audit.md`）
- 严格口径审计后有效 strict：AC18 true-strict v1（21 positive / 32 tested；
  truth tp 19 / fn 13 / recall 0.5938，2 个 truth 外 unlabeled）；AC20 v33、
  DIR-615 v3、AC18 v3 已撤回，DIR-825 v14、M32 v1 待动态审计重验；汇总见
  `docs/2026-12-29-Cross-Firmware-Benchmark-v1.md`
- 自动闭环证据：
  - DIR-825 heldout：4 records / 0 positive（使用旧自动 hints 的历史结果）
  - M32：2 records / 1 positive（使用旧自动 hints）
  - Tenda AC18 `--no-auto-hints`：2 records / 0 positive，**dynamic_no_crash**（仍用了 runtime_profiles，不算严格的无 profile 盲测）
  - Tenda AC18 strict v3（旧）：**已撤回**，7/32 的 auto-loop 仍使用
    `tenda-ac18-httpd` profile，并非 strict profile-less。
  - Tenda AC18 true-strict v1（新）：36 records / 21 positive，truth tested 32 /
    tp 19 / fn 13 / recall 0.5938 / precision null；2 个 truth 外 unlabeled；
    所有动态 record 审计为 `dynamic_profile=null`、`dynamic_support_profile_enabled=false`。
    见 `docs/2026-12-29-AC18-TrueStrict-v1.md`。
  - AC20 v4：11 records / 6 positive（全是 dynamic_crash，113.1s）——**用了 SHA 匹配的 ac20-httpd support_profile**，不是无 profile 盲测
  - AC20 clean profile-less v6 / v8 / v9 / v10 / v11 / v13 / v15：11 records /
    **7 positive**；metadata
    `profile_assisted=false / support_profile_used=false / runtime_profiles_used=0 /
    auto_hints_used=false`。这里没有传 truth；离线严格 dynamic_crash truth 为
    7/11 tested，precision 因无负例 truth 不计算。v8 在失败轮留下
    runtime_probe（waiting_port → 192.168.0.1 / br0 / /main.html）。
    v12/v14/v16 因模型生成无效登录请求/repair no-op 失败，未到 dynamic。
  - AC20 v15 accepted-adapter replay（Round 18，report 间服务重启）：
    11 records / **8 positive**；truth tested 11 / tp 8 / recall 0.7273 /
    precision null，新增 `setSchedWifi`。这是非盲 replay，不能当 new blind
    discovery。
  - AC20 strict profile-less v19（Round 21，JS 登录请求线索 + 空 POST
    login guard + composer 输出预算）：accepted→dynamic_done，11 records /
    **7 positive**；truth tested 11 / tp 7 / recall 0.6364 / precision null；
    metadata 全 blind，validate `blind_evidence=true / warnings=[]`。
    accepted adapter 使用 `/login/Auth` + `username=admin&password=md5(admin)`。
    v17/v18 在 discovery 阶段因模型输出截断失败，保留为负证据。
  - AC20 strict profile-less v20（Round 22，chain-scoped auth pre-requests）：
    accepted→dynamic_done，11 records / **8 positive**；truth tested 11 /
    tp 8 / recall 0.7273 / precision null，新增 `setSchedWifi`；metadata 全
    blind，validate `blind_evidence=true / warnings=[]`。剩余漏报
    `form_fast_setting_wifi_set`、`formsetpptpserver`、
    `saveparentcontrolinfo`。
  - AC20 strict profile-less v21（Round 23，guard-shaped dot payload +
    sibling 字段）：accepted→dynamic_done，11 records / **9 positive**；
    truth tested 11 / tp 9 / fn 2 / recall 0.8182 / precision null，新增
    `formSetPPTPServer`；metadata 全 blind，validate
    `blind_evidence=true / warnings=[]`。剩余漏报
    `form_fast_setting_wifi_set`、`saveparentcontrolinfo`。
  - AC20 strict profile-less v22（Round 24，JS page schema + helper 前置字段）：
    accepted→dynamic_done，11 records / **10 positive**；truth tested 11 /
    tp 10 / fn 1 / recall 0.9091 / precision null，新增
    `saveParentControlInfo`；metadata 全 blind，validate
    `blind_evidence=true / warnings=[]`。仅剩
    `form_fast_setting_wifi_set`（Round 25 曾按认证门槛处理；Round 26 更正为
    handler 自身的 `ssid` 守卫）。
  - AC20 strict profile-less v23（Round 25，`auth-required` 分类）：
    accepted→dynamic_done，11 records / **10 positive**；truth tested 11 /
    tp 10 / fn 1 / recall 0.9091 / precision null；metadata 全 blind，
    validate `blind_evidence=true / warnings=[]`。C0003 的 5 条登录重定向
    载荷全部记为 `auth-required`，链结论从 v22 的 `dynamic_no_crash` 修正为
    `dynamic_unverified`；Round 26 复核确认该 302 是 handler 的 `ssid`
    空值守卫，不是 R7 认证阻塞，cfmd/MTD 是独立问题。
  - AC20 strict profile-less v24（Round 26，直接 `$.post` 页面字段 + 跨链
    `sscanf` 形状/前缀）：accepted→dynamic_done，11 records / **11 positive**；
    truth tested 11 / tp 11 / fn 0 / recall 1.0 / precision null；metadata
    全 blind，validate `blind_evidence=true / warnings=[]`。新增
    `form_fast_setting_wifi_set`，C0003 chain 1 首个载荷 SIGSEGV。
  - AC20 strict profile-less v28（Round 27，review 候选动态验证 + format
    payload）：accepted→dynamic_done，12 records / **11 positive**；truth
    tested 12 / tp 11 / fn 1 / recall 0.9167 / precision null；metadata 全
    blind，validate `blind_evidence=true / warnings=[]`。新增动态测试
    `fromSetWirelessRepeat`，但它为 `dynamic_no_crash`；原有 11 个命中全部
    保持。
  - AC20 strict profile-less v31（Round 28，helper caller endpoint 传播 +
    崩溃后重启）：accepted→dynamic_done，14 records / **12 positive**；
    truth tested 14 / tp 12 / fn 2 / recall 0.8571 / precision null；
    metadata 全 blind，validate `blind_evidence=true / warnings=[]`。新增命中
    `save_virtualser_data`（C0016，经 `/goform/SetVirtualServerCfg` 的 `list`
    参数 SIGSEGV）；新增测试 `sub_48E628`（C0017）为 `dynamic_no_crash`；
    C0004 `fromSetWirelessRepeat` 仍为 `dynamic_no_crash`。
  - AC20 strict profile-less v33（Round 29，binary caller 字段采集 +
    sscanf 控制字符分隔）：accepted→dynamic_done，14 records / **13 positive**；
    truth tested 14 / tp 13 / fn 1 / recall 0.9286 / precision null；metadata
    全 blind，validate `blind_evidence=true / warnings=[]`。新增命中
    `sub_48E628`（C0017，经 `/goform/SetIpMacBind`，`bindnum=1` 伴随字段
    + CR 分隔 `list` 触发 `strcpy` SIGSEGV）；唯一 tested miss 为
    `fromSetWirelessRepeat`。
  - DIR-825 Rev.B 2.10WWB01 strict profile-less v1/v2/v3：旧弱 acceptance 下到了
    dynamic_done，4 records / 0 positive；但 **Round 9 truth 评测 recall=0/4**
    （`data/truth-dir825.json`，4 个已知正例），且 v3 的 login POST 返回跳回
    login.asp 的 200，是假接受，**不计入 valid accepted→dynamic 成功**。
    v4 在加固 gate 后 `runtime_repair_failed`，未到 dynamic。
  - DIR-825 strict profile-less v5（Round 15，proc 启动前挂载 + 登录表单
    base64 线索）：accepted→dynamic_done，4 records / **1 positive**；
    metadata 全 blind；truth tested 4 / tp 1 / recall 0.25 / precision null，
    命中 `sub_414134`。剩余漏报是 8B payload、companion fields、report 间
    服务重启/隔离问题。
  - DIR-825 strict profile-less v10（Round 16，cmdi 别名 + 静态表单
    companion fields + rootfs-aware marker）：accepted→dynamic_done，
    4 records / **2 positive**；truth tested 4 / tp 2 / recall 0.5 /
    precision null，命中 `sub_413C60`、`sub_414134`；剩余 `sub_413868`（8B）
    和 `set_basic_api`（跨 report 服务死亡/endpoint 映射）。
  - DIR-825 strict profile-less v11（Round 17，exact-length command payload +
    2 字符短 marker）：accepted→dynamic_done，4 records / **3 positive**；
    truth tested 4 / tp 3 / recall 0.75 / precision null，新增命中
    `sub_413868`；剩余 `set_basic_api`。
  - DIR-825 v11 accepted-adapter replay（Round 18，report 间服务重启）：
    4 records / 3 positive；`sub_414134` crash 后自动重启 accepted service，
    `set_basic_api` 从 `dynamic_unverified` 变为真实 `dynamic_no_crash`；
    truth 仍 3/4。非盲 replay。
  - DIR-825 strict profile-less v13（Round 20，queue 去重修复 +
    MIPS route-caller endpoint 推导 + guard 字段提取）：
    accepted→dynamic_done，4 records / **4 positive**；truth tested 4 /
    tp 4 / recall 1.0 / precision null；validator `blind_evidence=true /
    warnings=[]`。`set_basic_api` 命中 chain 16（1024B 栈目标），
    `/send_log_email.cgi` + `dmz_ipaddr` 2048B → SIGSEGV。
  - DIR-825 strict profile-less v14（Round 32，当前 AC20 v33 同一套代码的
    跨固件复验）：accepted→dynamic_done，4 records / **4 positive**；
    truth tested 4 / tp 4 / recall 1.0 / precision null；validator
    `blind_evidence=true / warnings=[]`。说明 review 候选、caller endpoint、
    MIPS caller 字段采集与 sscanf 修复没有破坏 DIR-825，也不是 AC20 专用
    逻辑。详见 `docs/2026-12-29-DIR825-Strict-Blind-v14-Cross-Firmware.md`。
  - Tenda AC15 strict profile-less v1（Round 32）：**结果无效**。运行时 VM
    磁盘 100% 满，远端 adapter 写成 0 字节且旧 root-owned result 未清除，
    读回了旧结果；rootfs 还带有历史 profile 遗留的 nvram/shim 资产。只能
    作为环境故障记录，不能作为 AC15 不能 strict 的结论；干净复测前需释放
    磁盘并准备未注入资产的 rootfs。详见
    `docs/2026-12-29-AC15-Strict-Blind-v1-Negative.md`。
  - Tenda AC15 strict profile-less v2（Round 36，干净 rootfs）：有效负证据。
    `httpd` 立即 rc=1；修复尝试加入 `/bin/cfmd` 后 cfmd 也 rc=1，未产生
    `/var/cfm_socket`，最终 `runtime_repair_failed` / `duplicate_adapter`。
    说明缺少通用 Tenda cfmd/nvram shim/seed 干预；详见
    `docs/2026-12-29-AC15-Strict-Blind-v2-Clean-Negative.md`。
    **Round 39 更正**：v2 的 rc=1 来自 Windows staging 丢失可执行位/
    `libz.so.1` soname，不是 nvram 缺失；该负证据作废。恢复后在 v4 中
    cfmd 可启动并产生 cfm_socket，httpd 声明监听 192.168.0.1，但 wait_port
    仍超时，cfmd 日志含 segv/reboot；仍未到 dynamic。详见
    `docs/2026-12-29-AC15-Strict-Blind-v4-Clean-Partial.md`。
  - D-Link DIR-615 C2 strict profile-less v1（Round 33）：同样受 VM 磁盘满、
    0 字节 adapter 写入和旧 root-owned result 残留影响，**不是有效负证据**。
    清理磁盘并修复远端临时文件清理后，v3 在 attempt 1 直接 accepted。
    详见 `docs/2026-12-29-DIR615-Strict-Blind-v1-Negative.md`。
  - D-Link DIR-615 C2 strict profile-less v3（Round 34，当前通用代码）：
    accepted→dynamic_done，2 records / **2 positive**；truth tested 2 / tp 2 /
    recall 1.0 / precision null；0 次模型调用、总耗时 53.3s；validator
    `blind_evidence=true / warnings=[]`。新增 `httpd` 参数 fallback 与远端
    adapter/result 的 sudo 清理、空写入快速失败；详见
    `docs/2026-12-29-DIR615-Strict-Blind-v3-Success.md`。
  - D-Link M32 A1 1.11B02 strict profile-less v1（Round 35，当前通用代码）：
    accepted→dynamic_done，2 records / **2 positive**（均
    `dynamic_confirmed`）；truth tested 2 / tp 2 / recall 1.0 / precision
    null；repair 2 rounds，3 次模型调用、28965 tokens、总耗时 18.8s；
    validator `blind_evidence=true / warnings=[]`。详见
    `docs/2026-12-29-M32-Strict-Blind-v1-Cross-Firmware.md`。
  - DIR-825 Round 20 accepted-adapter replay：4 records / 4 positive；
    truth 4/4；replay `validate` 带 metadata warning，**非 blind evidence**。
  - M32 strict profile-less v6：有效失败，stage `runtime_repair_failed`（3 rounds
    duplicate adapter），证据在 `docs/evidence/2026-12-28-m32-strictblind-v6/`。
    失败后的 runtime probe 已触发，模型采纳了 csmanuds/mtd3/目录等部分候选，
    但漏了 host `192.168.123.254`、mode patch、DHMAPI 登录；无 dynamic，不计算
    M32 truth recall。
  - M32 strict profile-less v7（Round 12，加入 probe adoption diff 反馈）：
    accepted→dynamic_done，2 records / **1 positive**；metadata 全 blind；
    失败轮 runtime_probe 缺失 critical steps 被模型补齐（csmanuds、mtd3、br0、
    mode patch、wait_port）。离线 truth：tested 2 / tp 1 / recall 0.5，
    precision null（无负例）。
  - M32 strict profile-less v8（Round 13，当前 repo 复现 + DHMAPI pre-request
    协议级识别）：同样 accepted→dynamic_done，2 records / 1 positive / 47.0s；
    metadata 全 blind；truth 仍 1/2 tested。
  - M32 strict profile-less v9（Round 14）：把绝对 marker 缩短到 15 字符，
    `sub_419930` 的 value_len 回到 44B，但仍无 marker，truth 仍 1/2 tested；
    这是“长度假设不充分”的有效负结果。
  - M32 strict profile-less v10（Round 14，相对 marker + rootfs marker 搜索）：
    accepted→dynamic_done，2 records / **2 positive** / 18.7s；metadata 全 blind；
    truth tested 2 / tp 2 / recall 1.0 / precision null。clean rootfs 恢复了
    固件静态 `/tmp/www3`，并删除运行产物；restore 不是 profile/hint。
  - M32 strict profile-less v11（Round 15 回归）：在新增 proc 启动前挂载与
    登录表单线索后仍为 2 records / 2 positive / 18.9s，truth 2/2 tested。
  - M32 strict profile-less v15（Round 16，structural probe fallback 后）：
    accepted→dynamic_done，但 echo marker 导致 2 records / 1 positive，
    truth 1/2 tested；是 marker 命令兼容性的负证据。
  - M32 strict profile-less v16（Round 16，rootfs-aware marker 选择）：
    2 records / 2 positive，truth 2/2 tested，recall 1.0，precision null。
  - M32 strict profile-less v17（Round 17 回归）：仍为 2 records / 2 positive，
    truth 2/2 tested，recall 1.0，precision null。
- 没有 truth 的 run 只能报 discovery；不得报 recall/precision。

## 1. 两个必须分开的评测口径

1. **profile-assisted**：使用了 support_profile / runtime_profiles / auto hints / 旧 accepted adapter evidence。
   - 可证明“能复用已知配置”，但不能证明通用。
   - AC20 v4 属于这一类。
2. **profile-less blind**：同一个 rootfs，**禁用 support_profile、runtime_profiles、auto_hints、truth**。
   - 这是长期目标真正要看的通过率与查全/查准口径。

## 2. 里程碑

### M1 — 盲测开关与指标隔离
- pipeline / staged / result 里显式记录 `profile_assisted`、`profile_source`
- CLI：`--no-auto-hints`、`--no-support-profile`、`--no-runtime-profiles`（至少要一个方便启用 blind mode 的总开关）
- result 记录每次 run 是 assisted 还是 profile-less；防止把 AC20 这种算成 blind
- 测试：开关关闭 profiles 后同一 rootfs 不再看到 host_assets / support_profile

### M2 — 从 staged 事实自己发现 host / bootstrap / arch
- 从 staged facts、briefing 的 network/URL/binary strings、nvram defaults、login page candidates 推导 host/port/bootstrap
- 不读 data/service-profiles；
- 目标示例：AC20 在没有 support_profile 时，能从 rootfs / staged 信息发现 `192.168.0.1`、`/main.html`
- 用 `--no-support-profile --no-auto-hints` 重跑 AC20 作为第一台严格 profile-less 靶子

### M3 — 失败驱动 runtime probing + Greenhouse/FirmCure 式通用干预
- 失败分类：no-listener、port timeout、start_process 退出、mtd/read-only、lib 缺失、cfmd/nvram
- 自动探测 rootfs：/dev mtd、/lib shim、/etc config、启动脚本和挂载点
- 通用干预步骤（由证据/条件驱动，不按固件名硬编码）：
  - copy_host_file / copy_file / patch_file / write_text
  - ensure_dummy_interface / nvram conf / mtd stub / qemu env / wait_port
- 将 intervention 的适用条件、证据、成功例子写成目录，供 AdapterComposer/AutoRepair 用

### M4 — 动态 verdict 的证据 validator
- dynamic_confirmed / dynamic_crash / dynamic_unverified / dynamic_no_crash 严格区分
- no-listener / 环境不可达 不得判成候选漏洞，也不得当成“已验证安全”
- 给 no_crash/unverified 做证据复核（FirmAgent/RepoAudit/IRIS 思路）
- truth 存在时：按 tested truth 计算 recall，另列 precision（需负例）；无 truth 时只报发现

### M5 — Benchmarks（每轮都跑）
- 6 case：必须 ≥ 21/22 且 no truth→no recall 口径不变
- DRO/A20/Tenda/AC20 edge cases 回归
- 每次至少一台 profile-less 新固件尝试；通过数/失败阶段入表
- 记录 tok/calls/rounds/time；防止通过加预算伪造提升

## 3. 每轮固定流程

1. 选一个里程碑中的最小改动
2. 写代码 + 单测（不能只改 prompt）
3. 用现有 staged 数据复测（不调用 LLM 的确定性检查优先）
4. 用真实目标固件跑一次；失败也留 evidence
5. 更新本计划的状态表
6. commit + push GitHub

## 4. 验收标准（长期）

- 至少 **1 台 profile-less、无 auto hints、无 truth** 的新固件：accepted → auto_loop → dynamic verdict。
- 6 case 回归 ≥ 21/22；全量测试全部通过。
- result/文档明确标出 assisted 还是 profile-less；不伪造 recall/precision。
- 新代码不得按固件名特判；任何经验必须进入可审计的 evidence profile/干预目录，并能在 blind 模式禁用。

## 5. 进度与下一步（Round 29 后）

- **M1**：完成。盲测开关、metadata、qemu ELF 选择、child signal monitor 均有测试。
- **M2**：部分完成。`network_host_hints` 已从 default cfg 通用提取 host；AC20
  在无 support profile / runtime profile / auto hints 下自动发现 host 并跑到
  dynamic verdict。DIR-825 自动发现 host，且在 proc 挂载、登录表单编码线索、
  `cmdi` 类别统一、静态表单 companion fields、exact-length payload + 短 marker
  后 truth recall 从 0/4 提升到 3/4；Round 20 又通过 route-caller endpoint
  推导、guard 多字段提取与 queue 去重修复达到 strict-blind 4/4。Round 21
  加入 AJAX 登录 endpoint/字段/哈希/页面默认值提取、空 POST login guard 与
  JS/Basic 确定性 fallback；AC20 strict-blind v19 恢复 accepted→dynamic
  （truth 7/11）；Round 22 通过 chain-scoped accepted auth pre-request 达到
  strict-blind 8/11，新增 `setSchedWifi`；Round 23 通过 guard-shaped 点分
  payload 与 sibling 字段补齐达到 9/11，新增 `formSetPPTPServer`。
  Round 24 通过 JS page schema 与 helper 前置字段补齐达到 10/11，新增
  `saveParentControlInfo`。Round 25 增加 `auth-required` 通用分类：登录页
  重定向/401/403 不再算 no-crash；AC20 v23 仍为 10/11，C0003 链结论修正为
  `dynamic_unverified`。Round 26 增加直接 `$.post` 页面字段提取、跨链
  `sscanf` 形状/前缀与非敏感页面字段补齐，AC20 v24 达到 **11/11**；同时
  更正 C0003 的 302 来自 handler 的 `ssid` 守卫而不是认证。Round 27 增加
  review 候选动态验证（需 keep 链、可被请求控制的源、明确 found endpoint）
  与 format-string 参数位置载荷；AC20 v28 把 `fromSetWirelessRepeat` 纳入
  动态测试，truth tested 11→12，新增项为 `dynamic_no_crash`，原有 11 个
  命中保持。Round 28 增加 firmware-wide endpoint 聚合、helper 的
  `source.location` caller→handler 传播与 `include_filtered` 动态队列，
  AC20 v31 新增命中 `save_virtualser_data`，truth tested 12→14、tp 12、
  fn 2（`fromSetWirelessRepeat`、`sub_48E628`），原有命中保持。Round 29
  增加 MIPS caller 字面量字段采集（`bindnum`）与 sscanf 控制字符/scan-set
  解析，AC20 v33 新增命中 `sub_48E628`，truth tested 14、tp 13、fn 1
  （仅 `fromSetWirelessRepeat`）。更复杂的
  JS token/签名与更多架构 caller 扫描仍需继续。
- **M3**：显著推进。FirmCure minimal plan、失败驱动 repair、qemu auto-install
  （包括 rootfs 无 qemu 时按 ELF 从 host 安装）、child-process crash 监控、
  failure-driven runtime probe（qemu/mtd/nvram/cfmd blocker 分类 → rootfs
  probe → repair prompt/trace，支持 `/sbin/httpd`）、accepted-adapter auth
  pre-requests + ServiceSession cookie jar、空 output step failure 的 blocker
  fallback（让 probe 不再静默跳过）、probe adoption missing-critical-step
  diff 反馈（让模型补齐 host/依赖/device/patch/wait_port）、new-firmware
  相对 marker + rootfs marker 搜索（规避带路径 marker 在部分 handler 下
  不产生副作用）、AdapterExecutor 服务启动前 proc/sys 挂载（恢复客户端键/
  登录会话）、登录表单字段与 base64 JS 编码线索、`cmdi` 命令类别统一、
  静态表单 companion fields、rootfs-aware marker 命令、模型 no-op 时的
  structural probe/acceptance redirect fallback、exact-length command payload
  + 2 字符短 marker 搜索、report 间崩溃服务自动重启、旧 queue 的有界目标
  重排、MIPS route-handler→目标函数 GOT 调用扫描、按表单数量排序的
  endpoint fallback、guard 多字段参数提取、JS 登录请求线索提取（AJAX
  endpoint/method/字段/selector/md5/base64/页面默认值）、空 POST 登录 guard、
  JS/Basic 确定性 fallback、composer 输出预算 1200→2000、accepted auth
  pre-request 的 `scope=chain`（每 chain 登录一次，recipe/manual 仍每
  payload）、guard-shaped 点分 payload（长段轮换）与同函数 sibling 字段
  自动补齐、JS page schema（setUrl + submit object fields）、helper-token
  缺失前置字段补齐、HTTP 登录重定向/401/403 的 `auth-required` 通用分类与
  validator 兼容、直接 `$.post` 数据对象字段提取、同函数 `sscanf` 跨链
  形状/前缀、非敏感页面字段补齐、review 候选入队与明确 endpoint 门槛、
  printf 族 format 参数位置的 `%s`/`%08x` 载荷、`adapt_chain` 保留
  `argument_index`、firmware-wide endpoint 去重聚合、helper
  `source.location` caller→handler 注册候选解析、
  `include_filtered` 动态队列、source.location 参数名回退、崩溃结果后强制
  重启下一服务、MIPS32 caller 字段采集（capstone 可选依赖）、
  `_delimited_guard` 控制字符转义与宽度/scan-set/抑制转换解析已具备；
  DIR-825 strict-blind v13 truth 4/4，AC20 replay truth 8/11，AC20 v19
  strict-blind truth 7/11、v20 truth 8/11、v21 truth 9/11、v22 truth
  10/11、v23 truth 10/11、v24 truth 11/11、v28 truth 11/12（新增
  `fromSetWirelessRepeat` 为 no-crash）、v31 truth 12/14（新增命中
  `save_virtualser_data`，`sub_48E628` 为 no-crash）、v33 truth 13/14
  （新增命中 `sub_48E628`，仅 `fromSetWirelessRepeat` miss）；更多架构的 caller
  扫描与复杂
  JS token/签名仍未完成；Round 26 已证明 AC20 C0003 的 302 是 handler
  自身的 `ssid` 空值守卫（R7 在 `g_User` 为空时放行），cfmd/MTD 配置服务
  缺失仍是独立的 runtime intervention 问题；
  probe 仍由模型选择性采用，host asset donor 与自动执行/验证还未完成。
- **M4**：`mango.dynamic.evidence_validator` 校验 dynamic verdict、pipeline
  metadata/blind 标记与 truth recall/precision；Round 9 落地 DIR-825 truth 并发现
  0/4 recall；同时加固自动 acceptance（last HTTP + login guard），必须区分
  “acceptance 通过”和“真正认证/状态正确”。Round 25 增加 `auth-required`
  行状态，validator 允许对照组为 `auth-required`，但不会把它算成正向证据。
  Round 26 复核发现 handler 自身也会返回登录跳转，已将状态文案改为“未
  证实请求到达目标 sink”。Round 27 的 truth 评测把 review 候选纳入后
  tested_truth 从 11 增至 12，`fn=1` 如实记为 `fromsetwirelessrepeat`，
  precision 仍为 null。Round 28 纳入 helper caller endpoint 后 tested_truth
  增至 14，tp 12 / fn 2（新增 `save_virtualser_data` 命中，C0017
  `sub_48E628` 仍未证实），precision 仍为 null。Round 29 通过 caller
  字段采集与 sscanf 控制字符分隔确认 `sub_48E628` 为 `dynamic_crash`，
  tested_truth 仍为 14，tp 13 / fn 1，precision 仍为 null。文档见 M4 /
  Round 9 文档。
- **M5**：持续中。Round 22 6 case 21/22、`Ran 782 tests / OK (skipped=4)`；
  严格 profile-less 的有效
  accepted→dynamic 成功：AC20 v15/v19（truth 7/11 tested）、AC20 v20
  （truth 8/11 tested，recall 0.7273、precision null）、AC20 v21
  （truth 9/11 tested，recall 0.8182、precision null）、M32 v17（truth
  2/2 tested，recall 1.0、precision null）和 DIR-825 v13（truth 4/4 tested，
  recall 1.0、precision null）；Round 24 AC20 v22 达到 truth 10/11 tested，
  recall 0.9091、precision null；Round 25 AC20 v23 仍为 10/11，C0003 由
  `dynamic_no_crash` 修正为 `auth-required`/`dynamic_unverified`；Round 26
  AC20 v24 达到 truth 11/11、recall 1.0、precision null；Round 27 AC20 v28
  测试 12 个 truth，tp 11 / fn 1（`fromSetWirelessRepeat`），recall 0.9167、
  precision null；Round 28 AC20 v31 测试 14 个 truth，tp 12 / fn 2
  （`fromSetWirelessRepeat`、`sub_48E628`），recall 0.8571、precision null；
   Round 29 AC20 v33 测试 14 个 truth，tp 13 / fn 1（`fromSetWirelessRepeat`），
   recall 0.9286、precision null。
   后续 AC18 true-strict v1（strict 口径审计修正后）测试 32 个 truth，
   tp 19 / fn 13，recall 0.5938、precision null；2 个 truth 外 unlabeled；
   所有动态 record 审计 profile=null / enabled=false。旧 AC18 strict v3 的
   7/32 因动态阶段使用 `tenda-ac18-httpd` profile 而撤回。旧 profile-assisted
   baseline 为 22/32 = 0.6875；新结果少 3 个 truth。见
   `docs/2026-12-29-AC18-TrueStrict-v1.md`。
  模型输出波动
  会导致部分运行停在
  discovery/repair；AC20 v12/v14/v16、v17/v18（discovery 截断）、M32 v13、
  DIR-825 v9 作为负证据保留；
  replay 结果（AC20 8/11、DIR-825 4/4）与 strict blind 结果分开记录。
  后续继续做未见固件尝试，
  并把失败阶段/token 用时入表。
  2026-12-29 动态 profile 审计更正：AC20 v33、DIR-615 v3、旧 AC18 v3 的
  strict 标签撤回；当前有效 strict 以 AC18 true-strict v1 为准。

Round 19 对 Round 10 之后累计改动做了完整 6 case 回归：21/22，全部
case_runner rc=0，结束后无残留 80 监听；本轮未新增功能代码。

Round 20 修复了 `set_basic_api` 此前被 `dynamic_queue` 去重吞掉 1024B 栈链
的问题，并加入 route-caller endpoint 推导与 guard 字段提取；DIR-825
strict-blind v13 达到 4/4。6 case 回归结果见 Round 12 文档。

Round 21 加入 JS 登录请求线索、空 POST login guard、确定性 login fallback，
并修正 composer 输出预算；AC20 strict-blind v19 恢复 11 records / 7 positive，
但 truth recall 仍为 7/11。6 case 回归结果见 Round 13 文档。

Round 22 发现 v19 的 auth pre-request 在每个 payload 前重复执行，延迟 crash
被登录请求抢先触发而误记 env-broken；加入 `scope=chain` 后 AC20 v20 strict-blind
达到 8/11（新增 `setSchedWifi`）。剩余三个 handler 中
`form_fast_setting_wifi_set` 的受保护 handler 在匿名/Basic/login cookie 下都返回
登录跳转，hidden 默认凭据不能证明可认证。6 case 回归结果见 Round 14 文档。

Round 23 从 guard 提取 delimited sscanf 格式，生成 4 段点分长组件 payload，
并从同函数 source 字段补上 sibling `endIp`；C0002 strict-blind v21 新增命中
`formSetPPTPServer`，truth 达到 9/11。剩余 `form_fast_setting_wifi_set`
的真实认证与 `saveParentControlInfo` 的 `errCode=1` 字段校验。6 case 回归
结果见 Round 15 文档。

Round 24 从 `setUrl` + `subObj` 提取 JS page 请求字段，并从 helper 名 token
识别缺失前置字段；C0013 自动补 `time=00:00-00:01` 后进入漏洞块，AC20 v22
达到 10/11，仅剩 `form_fast_setting_wifi_set`（Round 25 曾按认证门槛处理；
Round 26 更正为 handler 自身的 `ssid` 守卫）。6 case 回归结果见 Round 16 文档。

Round 25 把登录页重定向/401/403 统一记为 `auth-required`，链级结论落为
`dynamic_unverified`，避免把认证门槛误记为 no-crash；AC20 v23 仍为 10/11，
但 C0003 的链结论从 `dynamic_no_crash` 修正为 `dynamic_unverified`。认证
调查确认 accepted adapter 只启动 httpd，`g_User`/`g_Pass` 因 cfmd 配置服务
未初始化而为空，cfmd 在无 MTD 的测试 rootfs 中启动失败。6 case 回归 21/22，
全量测试 745 passed / 4 skipped，结果见 Round 17 文档。

Round 26 更正了 Round 25 的认证判断：C0003 的 `302 -> login.html` 来自
`form_fast_setting_wifi_set` 在 `ssid` 为空时自己调用的 `websRedirect`
（gdb 命中 `0x4422bc`），不是 R7 认证阻塞；`g_User`/`g_Pass` 为空时 R7
反而放行。cfmd/MTD 仍是独立问题，但不是该 truth 的阻塞原因。Round 26 从
直接 `$.post("goform/...", data)` 数据对象提取页面字段，从同函数 sibling
`sscanf` 与 `*Var == 45` 提取冒号分隔/`-` 前缀形状，并只为 helper token
匹配的字段补非敏感页面值（跳过 pass/pwd/token 等字段）。AC20 strict-blind
v24 达到 **11 records / 11 positive**、truth tested 11 / tp 11 / recall 1.0 /
precision null，新增 `form_fast_setting_wifi_set`；C0003 chain 1 首个载荷即
SIGSEGV。validator `ok=true / blind_evidence=true`。6 case 回归 21/22，全量
测试 747 passed / 4 skipped，结果见 Round 18 文档。

Round 27 让函数级 decision 为 `review`、但有 kept 链、可被请求控制的源与
明确 `found` endpoint 的候选进入动态验证（`auto_batch.review_candidate`、
`function_keep.dynamic_queue(include_review=True)`、`review_queue` 参数、
`_queued_folders` 同步），并为 printf 族 format 参数位置追加
`%s`×32 / `%08x.`×32 载荷（`adapt_chain` 保留 `argument_index`）。AC20
strict-blind v28 达到 **12 records / 11 positive**，truth tested 12 / tp 11 /
fn 1（`fromSetWirelessRepeat`）/ recall 0.9167 / precision null；原有 11 个
命中全部保持，validator `ok=true / warnings=[] / blind_evidence=true`，
10 次重启 executed/ok。Round 27 最终代码的 Round 19 完整重跑仍为 6 case
21/22（6 个 `case_runner` 全部 rc=0）；6 个 case 的 report 集中 review 候选
为 0、queued format 参数链为 0，与 Round 18 的 21/22 一致；全量测试
753 passed / 4 skipped。结果见 Round 27 / Round 19 文档。

Round 28 把 firmware-wide endpoint 聚合与 helper caller 传播接入动态入口：
`auto_batch.load_reports` / `firmware_endpoints`、`poc_build.caller_endpoint_for`
（found，或 candidate+registration+精确 handler 名）、
`auto_batch.helper_candidate`（只针对
`filtered/not-form/from-handler-and-no-endpoint`）、
`function_keep.dynamic_queue(include_filtered=True)` 与
`source.location` 参数名回退；另在 new-firmware 主循环中记录上一条
`dynamic_crash` 并在下一个 report 前强制重启服务，避免探针竞态产生
`no-listener`。AC20 strict-blind v31 达到 **14 records / 12 positive**，
truth tested 14 / tp 12 / fn 2 / recall 0.8571 / precision null；新增命中
`save_virtualser_data`（`/goform/SetVirtualServerCfg` 的 `list` 参数，
chain 1 首个 64B 载荷 SIGSEGV）。C0017 `sub_48E628` 经
`/goform/SetIpMacBind` 测试为 `dynamic_no_crash`；C0004
`fromSetWirelessRepeat` 仍为 `dynamic_no_crash`。12 次重启全部 executed/ok，
validator `ok=true / warnings=[] / blind_evidence=true`，全量测试
759 passed / 4 skipped。Round 28 最终代码的 Round 20 完整重跑仍为 6 case
21/22（6 个 `case_runner` 全部 rc=0），与 Round 19 一致。结果见 Round 28 /
Round 20 文档。

Round 29 增加 `mango/analysis/binary_fields.py`（capstone 可选依赖，
MIPS32 caller 的 `$a1` 字面量字段采集，缺依赖/非 MIPS32 时返回空），
`dynamic_runner` 在 `caller_queue` 时把采集字段并入 companion fields；并修复
`_delimited_guard` 的控制字符转义（`\r` 等）与宽度/scan-set/抑制转换计数。
AC20 strict-blind v33 达到 **14 records / 13 positive**，truth tested 14 /
tp 13 / fn 1（`fromSetWirelessRepeat`）/ recall 0.9286 / precision null；
新增命中 `sub_48E628`（C0017，经 `/goform/SetIpMacBind`，`bindnum=1` 与
CR 分隔 `list` 在 chain 0 第二个载荷触发 `strcpy` SIGSEGV）。12 次重启全部
executed/ok，validator `ok=true / warnings=[] / blind_evidence=true`；
全量测试 `Ran 768 tests / OK (skipped=4)`（设置 `MANGO_AC20_BINARY`；
未设置时 skipped=5）。Round 29 最终代码的 Round 21 完整重跑仍为 6 case
21/22（6 个 `case_runner` 全部 rc=0），与 Round 20 一致。结果见 Round 29 /
Round 21 文档。

下一步优先继续 M2/M3/M4：truth19 中已测试 14 个，剩余 5 个未测试
（`formSetRebootTimer`、`sub_46A2AC`、`set_qosMib_list`、`TendaTelnet`、
`fromAdvSetMacMtuWan`）；唯一 tested miss 是 C0004
`fromSetWirelessRepeat`。后续应审查 C0004 的 wrapper 数据流/真实触发字段
（现有 2 条链与 format payload 均 no-crash），并继续 demoted/config 源函数
的静态链增强或受控配置源干预；同时继续 cfmd/MTD 等 runtime intervention、
把 MIPS caller/route 推理扩展到更多架构、完善复杂 JS token/签名，并寻找
新的 profile-less 固件；继续如实区分 no-crash 与安全。
