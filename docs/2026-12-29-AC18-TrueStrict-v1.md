# Tenda AC18 true-strict v1：真正 profile-less 的 36 队列 + coverage

日期：2026-12-29。

## 先纠正 7/32

上一版 AC18 v3 的 `7 records / 32` 不是有效 strict 结果：虽然 pipeline 顶层
metadata 写了 `profile_assisted=false`，但 `auto_loop` 仍在动态阶段按 SHA
匹配了 `tenda-ac18-httpd` support profile（36 个 `auto-loop.json` 均有
`environment.profile=tenda-ac18-httpd`）。同时动态路径因为
`external_service=True` 跳过了 coverage feedback，旧 22/32 baseline 中
**16 个 positive 全部来自 coverage feedback**。

本轮先修复了这两个结构性问题，再用 fresh discovery/repair 重跑，不再复用旧
accepted adapter。详细审计见
`docs/2026-12-29-Strict-Profile-Audit-Correction.md`。

## 输入

- rootfs（VM）：`/home/vboxuser/cross-fw/tenda-ac18-blind/rootfs`
- 本地 discovery rootfs：`runs/tenda-ac18-host/rootfs`
- binary：`/home/vboxuser/cross-fw/tenda-ac18-blind/rootfs/bin/httpd`
- 静态 reports：36 个；复制到 `/home/vboxuser/ac18-strict-v2-reports` 后删除
  旧 `dynamic.json` / `dynamic.md` / `auto-loop.json` / `coverage-feedback.json`，并
  去掉 report 里的 `dynamic` / `dynamic_validation`
- truth：`data/truth-ac15.json`（35 个函数；AC18 历史沿用 AC15 truth 口径）
- strict 参数：

```text
--no-support-profile --no-runtime-profiles --no-auto-hints
```

- `hints.json=[]`；无 auto hints、无 support profile、`runtime_profiles_used=0`。
- 动态阶段强制 `profile=None / support_profile_enabled=false`；每个结果 record
  都带 `dynamic_profile` 与 `dynamic_support_profile_enabled` 审计字段。

## 运行结果

- fresh discovery 成功；AutoRepairLoop 2 次 attempt 后 accepted
- host `192.168.0.1:80`；arch `arm`
- `accepted → dynamic_done`
- **36 records / 21 positive**
- validator：`ok=true / errors=[] / warnings=[] / blind_evidence=true`
  - `profile_assisted=false`
  - `support_profile_used=false`
  - `runtime_profiles_used=0`
  - `dynamic_support_profile_enabled=false`
  - `dynamic_profiles_used=[]`
  - `auto_hints_used=false`
- 9 次 report 间服务重启全部 `executed`，无 failed
- 耗时 3162.4s（约 52.7 分钟）
- 无残留 `qemu` httpd/cfmd，端口 80 为空

## 21 个 positive 的来源

初始 dynamic 直接得到 **6** 个：

- `GetParentControlInfo`
- `addWifiMacFilter`
- `formSetQosBand`
- `form_fast_setting_wifi_set`
- `fromAddressNat`
- `fromAdvSetLanip`

后置 coverage feedback 对 30 个非 positive report 执行，全部成功、无 errors，
得到 **15** 个 coverage-only positive：

- `formExpandDlnaFile`、`formSetCfm`、`formSetFirewallCfg`、
  `formSetPPTPServer`、`formSetPPTPUserList`、`formSetSpeedWan`、
  `formSetVirtualSer`、`formWifiBasicSet`、`fromAdvSetMacMtuWan`、
  `fromDhcpListClient`、`fromNatStaticSetting`、`fromSetRouteStatic`、
  `saveParentControlInfo`、`setSmartPowerManagement`、`sub_7343C`

链级 verdict 合计：`dynamic_crash=6`、`coverage_crash=15`（在
`coverage_positive_chains` / `positive_chains` 中记录）、`dynamic_no_crash=48`、
`dynamic_unverified=7`。`dynamic_confirmed=0`。

其中 `fromAdvSetMacMtuWan`、`sub_7343C` 不在 truth 名单中，是 **unlabeled
tool-only positive**；不能把它们算入 truth recall。

## truth 评分

`mango.dynamic.evidence_validator truth`（已支持 coverage positive）：

- positive truth：35
- tested truth（有 record）：32
- **tp：19**
- **fn：13**
- **recall：0.5938**
- precision：**null**（未提供负例 truth）
- unlabeled predictions：`fromadvsetmacmtuwan`、`sub_7343c`
- truth untested：3（`formquickindex`、`formsetsafewanwebman`、`fromwizardhandle`）

环境/判词口径：

- 所有 36 个文件 `env_broken=false`
- 只有 `fromSetSysTime` 的最终 control 为 `no-listener`（1 个 chain，
  `dynamic_unverified`）；如果只用“最终 control 有效”的分母，则
  tested 31 / tp 19 / recall **19/31 = 0.6129**
- `GetParentControlInfo` 有 1 条 no-listener chain，但同一 report 的另一条 chain
  是 `dynamic_crash`，因此它仍是 positive；该 no-listener chain 没有被当作
  no-crash
- no-listener 和 no-crash 始终分开统计

## 与旧 profile-assisted baseline 的关系

旧 AC18 auto_batch（profile-assisted，见
`docs/2026-12-27-AC18-AutoBatch-Truth35.md`）：36 records / 22 positive，
tested truth 32，tp 22，recall 0.6875。

本轮 true-strict：36 records / 21 positive，其中 19 个 truth positive、2 个
unlabeled tool-only positive，recall 19/32 = 0.5938。

集合关系（只比较 truth）：

- 本轮 truth positive 是旧 22 个 truth positive 的子集
- 旧有、本轮没有：`formSetIptv`、`formWifiWpsOOB`、`fromSetSysTime`
- 旧 baseline 也没有、本轮也没有的 truth：另 10 个
- 本轮多出的 2 个不是 truth 命中，不能用来抬高 recall

因此这轮依然比旧 profile-assisted baseline 少 3 个 truth 命中，但已经不再存在
“7/32” 的假低值；同时它现在是**可审计的 profile-less** 结果。旧 baseline 的
22/32 不能和之前的 7/32 直接比：前者带 profile 且包含 coverage，后者漏掉了
coverage 且动态阶段还偷偷用了 profile。

## 本轮修复（与结果直接相关）

1. **动态阶段 profile 泄漏**：`--no-support-profile` 此前没有传到远端
   `new_firmware_runner`；`auto_loop` 无条件按 binary SHA 匹配 profile。已加
   `use_support_profile` 参数、CLI/pipeline 传递、每个 record 的
   `dynamic_profile` / `dynamic_support_profile_enabled` 审计字段，并让 validator
   在声称 profile-less 时拒绝缺失审计或匹配到 profile 的结果。
2. **external-service 的 coverage 缺失**：accepted adapter 保持在线时
   `auto_loop` 直接跳过 coverage。新增 strict 后置 coverage pass，复用 adapter
   已准备的 `/etc`、`/webroot`、cfmd socket，在不加载 profile 的情况下运行。
3. **coverage 的认证缺失**：coverage 启动新 traced 服务后不 replay 登录
   pre-requests，认证失败后自然找不到碰撞。已把 `dynamic.json` 的
   `pre_requests` 传给 coverage，并在 coverage 的独立 service 上 replay。
4. **单链认证**：accepted adapter 的 probe 登录第一次会返回
   `auth-required` 并种下 session cookie，第二次才成功。pre-request 序列现在
   合并 probe bootstrap 与 action login；dynamic 循环遇到中间
   `auth-required` 不再提前终止，继续执行后续登录步骤。
5. **崩溃后被 retry 覆盖**：第一次 dynamic 已经出现 crash、后续 pre-request 因
   服务死亡返回 `no-listener` 时，auto_loop 之前仍会重试并用 no-listener 结果
   覆盖第一次的 crash。现已改为“首轮已有 positive 就不重试覆盖”，保证
   `formSetQosBand`、`form_fast_setting_wifi_set` 等 crash 不丢。
6. **外部服务 cfmd 重复启动**：见
   `docs/2026-12-29-External-Service-CFMD-DoubleStart-Fix.md`；本轮还补了
   rootfs 进程清理，最终无残留。

## 验证

- 全量测试：`Ran 782 tests / OK (skipped=4)`（设置 `MANGO_AC20_BINARY`）
- validator：`blind_evidence=true`，新增动态阶段审计字段全部为 false/空
- AC18 5-function strict smoke（`formSetCfm`、`addWifiMacFilter`、
  `formSetFirewallCfg`、`formSetQosBand`、`formSetIptv`）：5/5 positive，作为
  完整 run 前的回归，不单独计入 benchmark
- 本轮结果仍是 qemu-user/chroot 受控观察，不是真实设备漏洞利用证明
- 无负例 truth，precision 仍为 null

## 证据

- `docs/evidence/2026-12-29-ac18-truestrict-v1/`
  - `result.json`、`validate.json`、`truth.json`
  - `pipeline.log`、`full-test.log`
  - `accepted-adapter.json`、`discovery.json`、`proposed-adapter.json`、
    `repair.json`、`repair-ledger.json`、`staged.json`、`hints.json`
  - `dynamic-coverage-outputs.tar.gz`（36组 `dynamic.json` + `auto-loop.json` +
    `coverage-feedback.json`）
  - `dynamic-audit.json`（control/no-listener/env_broken/verdict/coverage 审计）
  - `comparison.json`（新旧 truth 集合对比）
- 旧 profile 泄漏审计：
  `docs/evidence/2026-12-29-strict-profile-audit-correction/auto-loop-profiles.json`
