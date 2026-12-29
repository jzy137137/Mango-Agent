# DIR-825 strict profile-less v14：跨固件通用性复验

日期：2026-12-29。

> **动态审计说明**：本页运行时的 `auto-loop.json` 未匹配 profile
> （`environment.profile=null`），但结果文件早于新增的动态审计字段；按更新后的
> validator，需用当前代码重跑并写出动态阶段审计后才能恢复正式 strict 标签。
> 见 `docs/2026-12-29-Strict-Profile-Audit-Correction.md`。

用户要求不要把注意力过度集中在 AC20，要验证固件通用性。本轮用与 AC20 相同的
当前代码，在另一台固件 **D-Link DIR-825 Rev.B 2.10WWB01** 上执行严格
profile-less 完整 pipeline：

```text
--no-support-profile --no-runtime-profiles --no-auto-hints
```

## 结果

- accepted → `dynamic_done`
- **4 records / 4 positive**
- repair：3 rounds 后 accepted；2 次模型调用、17715 tokens、91.0s
- 1 次 report 间服务重启 `status=executed / ok=true`
- pipeline metadata：
  - `profile_assisted=false`
  - `support_profile_used=false`
  - `runtime_profiles_used=0`
  - `auto_hints_used=false`
  - `hints_count=0`
- `evidence_validator validate`：`ok=true / warnings=[] /
  blind_evidence=true`
- truth（`data/truth-dir825.json`）：
  `tested_truth=4 / tp=4 / fn=0 / recall=1.0 / precision=null`

命中函数：

| folder | function | 动态结论 |
|---|---|---|
| 413868 | `sub_413868` | `dynamic_confirmed` (1) + `dynamic_no_crash` (1) |
| 413c60 | `sub_413C60` | `dynamic_confirmed` (1) + `dynamic_no_crash` (1) |
| 414134 | `sub_414134` | `dynamic_crash` (1) + `dynamic_no_crash` (1) |
| 41b6b0 | `set_basic_api` | `dynamic_crash` (1) + `dynamic_unverified` (1) |

## 通用性含义

- 这 4 个 positive 没有使用 AC20 的 support profile、runtime profile 或
  auto hints；同一套 `new_firmware_pipeline` 的 staged discovery、
  repair loop、accepted adapter 与动态 POC 逻辑在 DIR-825 上独立完成。
- 结果与 Round 20 的 DIR-825 strict-blind v13（同样 4/4）一致，说明
  Round 21–29 新增的 review 候选、caller endpoint、MIPS caller 字段采集、
  sscanf 控制字符解析与崩溃后重启没有破坏这台固件的命中，也证明这些
  通用机制并非只为 AC20 服务。
- 仍保持诚实口径：DIR-825 的 truth 只有 4 个正例，且没有负例 truth，
  precision 仍为 `null`；这不等于对所有函数的查准已经证明。

## 运行参数

- 本地 rootfs：`D:\chatgpt\cross-fw\dlink-dir825\rootfs`
- 远端 rootfs：`/home/vboxuser/dir825-rootfs-clean-20261228e`
- reports：`/home/vboxuser/new-firmware-dir825/reports`
- 远端 binary：`/home/vboxuser/dir825-rootfs-clean-20261228e/sbin/httpd`
- 远端 repo：`/home/vboxuser/mango-agent`
- 动态超时：600s

## 回归与限制

- 6 case 基线：Round 21 为 21/22；全量测试：`Ran 762 tests / OK
  (skipped=4)`（当前代码，未因本轮改动变化）；
- DIR-825 此前的历史失败（v2/v4）与 v14 成功分开记录；
- AC20 C0004 不再作为本轮目标继续追标签；truth19 当前仍按原标签记录为
  tested miss，已有外部 CVE 与直接 HTTP 探测审计。

## 证据

- `docs/evidence/2026-12-29-dir825-strictblind-v14/`
  - `result.json`、`accepted-adapter.json`、`validate.json`、`truth.json`
  - `pipeline.log`
  - `remote-dynamic/413868/dynamic.json`、`dynamic.md`
  - `remote-dynamic/413c60/dynamic.json`、`dynamic.md`
  - `remote-dynamic/414134/dynamic.json`、`dynamic.md`
  - `remote-dynamic/41b6b0/dynamic.json`、`dynamic.md`
