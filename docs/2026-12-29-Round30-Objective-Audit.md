# Round 30 目标审计与交接

日期：2026-12-29。

本文件在 Round 30/30 结束时，把长期目标的每一项与可复核证据、未完成项对齐。
结论：**长期目标仍未完全完成**；AC20 strict-blind 当前覆盖 14/19 truth，
13 个动态确认，1 个 tested miss（C0004），5 个未测试，precision 因无负例
truth 为 `null`。cfmd/MTD 的通用干预仍是独立未完成方向。

## 目标逐项核对

| 目标项 | 状态 | 证据 |
|---|---|---|
| 区分 profile-assisted 与 profile-less | 已实现 | `support_profile_used / runtime_profiles_used / profile_assisted / auto_hints_used` 元数据；`evidence_validator validate` 的 `blind_evidence`；AC20 v33 全 false/0 |
| pipeline 禁用 support_profile/hints 的盲测开关 | 已实现 | `--no-support-profile --no-runtime-profiles --no-auto-hints`；Round 19–21 回归与 AC20 v24–v33 均使用 strict blind |
| 用 staged 事实自己发现 host/port/启动方式 | 已实现并有未见固件结果 | staged discovery + accepted adapter + runtime probe；AC20 在无 profile/hints 下 accepted→dynamic；DIR-825/M32 strict-blind 记录见长期计划 |
| 失败驱动 runtime probing 与通用干预 | 部分完成 | qemu auto-install、proc/sys 挂载、adapter repair、accepted adapter 启动、report 间重启、崩溃后强制重启；**cfmd 配置服务 + MTD 仿真/干预未完成** |
| 至少一台无 profile 无 hints 新固件 accepted→dynamic verdict | 已实现 | AC20 strict-blind v24（11/11）→ v28（12/11）→ v31（14/12）→ v33（14/13）；validator blind=true |
| evidence validator 与 truth recall/precision | 已实现；precision 如实为 null | validator `ok=true / warnings=[]`；truth19 tested 14 / tp 13 / fn 1 / recall 0.9286 / precision null；负例支持见 `test_precision_requires_negative_truth` |
| 保持 6 case 21/22 | 保持 | Round 21（Round 29 最终代码）21/22，全部 `case_runner rc=0`；仅 DIR-816L 漏 `sub_40f700` |
| 全量测试 | 保持通过 | `Ran 762 tests / OK (skipped=4)`（设置 `MANGO_AC20_BINARY`；未设置时 skipped=5） |
| 每轮 evidence/commit/push | Round 1–28 已推送；Round 29 本地提交待推送 | 见下方提交/推送状态；网络恢复后需 `git push` |
| 不得把无 truth 的 positive 当 recall | 已遵守 | `result.json` 明确写 “No truth supplied: this is a discovery verdict, not recall.”；recall 只由 truth 离线评测产生 |

## AC20 truth19 当前账本

- 已测试 14 个，动态确认 13 个；
- 唯一 tested miss：`fromSetWirelessRepeat`（C0004）；
- 未测试 5 个：`formSetRebootTimer`、`fromAdvSetMacMtuWan`、`set_qosMib_list`、
  `sub_46A2AC`、`TendaTelnet`；
- 无负例 truth 集，precision 为 `null`；没有把 13 个 positive 写成对 19 个
  truth 的全量 recall（未测试项不进入分母）。

## Round 29 最终证据

- `docs/evidence/2026-12-29-ac20-binary-caller-companions-v33/`
  - `result.json`、`accepted-adapter.json`、`validate.json`、`truth.json`
  - `pipeline.log`
  - `remote-dynamic/C0016/dynamic.json`、`C0017/dynamic.json`
  - `full-test.log`、`full-test-noenv.log`
- `docs/evidence/2026-12-29-six-case-regression-round21/`
- 报告：`docs/2026-12-29-AC20-Binary-Caller-Companions-And-Sscanf-Control-Escapes.md`、
  `docs/2026-12-29-Six-Case-Regression-Round21.md`

Round 29 关键命中：C0017 `sub_48E628` 经 `/goform/SetIpMacBind`，由
binary caller 字段采集得到 `bindnum=1`，配合修复后的 CR 分隔 `list`
载荷，在 chain 0 第二个载荷触发 `strcpy` SIGSEGV。C0016
`save_virtualser_data` 仍命中。

## 提交与推送状态

- 已推送最后提交：`4b43c29`（Round 28）
- Round 29 本地提交：`83c8417`（`feat: harvest MIPS caller companion fields
  and parse sscanf control escapes; AC20 13 positive`）
- 推送阻塞：GitHub `https://github.com` 连续 `Connection reset` /
  `Failed to connect ... 443`，`curl` 返回 000；本地分支为
  `main...origin/main [ahead 1]`。该问题与代码/测试无关，需网络恢复后重试
  `git push`。

## 后续优先项（未完成）

1. 重试 `git push`，使 `83c8417` 进入远端；
2. 审查 C0004 `fromSetWirelessRepeat` 的 wrapper 数据流/真实触发字段
   （当前 2 条链、包含 format payload 的载荷预算均 no-crash），或确认其
   truth 标签是否应降级为未证实；
3. 继续覆盖剩余 5 个 truth（demoted/config 源函数），需要更扎实的静态链
   或受控配置源干预；
4. 构建负例 truth 集并实际测试，才能给出非 null 的 precision；
5. 完成 cfmd/MTD 的通用 runtime intervention，而不是固件特判；
6. 把 MIPS caller 字段采集扩展到 ARM/AArch64，并继续复杂 JS token/签名。

补充：公开的 [CVE-2025-13258](https://nvd.nist.gov/vuln/detail/CVE-2025-13258)
指向 `/goform/WifiExtraSet` 的 `wpapsk_crypto`，但本地 `fromSetWirelessRepeat`
handler 的字符串/指令扫描未引用该字段（`wpapsk_crypto` 只出现在 MIB 配置键
与 `sub_45BB10` 的 `extend_wpapsk_crypto` 线索中），详见
`docs/2026-12-29-C0004-External-CVE-And-Binary-Audit.md`。因此 C0004 是否
属于该样本的真实漏洞仍需版本对比；当前保留为 tested miss，不伪造命中。
