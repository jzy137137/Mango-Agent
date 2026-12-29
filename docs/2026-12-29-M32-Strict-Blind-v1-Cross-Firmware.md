# M32 A1 1.11B02 strict profile-less v1：跨固件成功 2/2

日期：2026-12-29。

> **动态审计说明**：本页运行时的 `auto-loop.json` 未匹配 profile
> （`environment.profile=null`），但结果文件早于新增的动态审计字段；按更新后的
> validator，需用当前代码重跑并写出动态阶段审计后才能恢复正式 strict 标签。
> 见 `docs/2026-12-29-Strict-Profile-Audit-Correction.md`。

继续验证当前通用 pipeline 的跨固件能力，本轮对 **D-Link M32 A1 1.11B02**
运行严格 profile-less 完整 pipeline：

```text
--no-support-profile --no-runtime-profiles --no-auto-hints
```

## 结果

- accepted → `dynamic_done`
- **2 records / 2 positive**，两个目标均 `dynamic_confirmed`
- repair：2 rounds 后 accepted；3 次模型调用、28965 tokens；总耗时 18.8s
- pipeline metadata：
  - `profile_assisted=false`
  - `support_profile_used=false`
  - `runtime_profiles_used=0`
  - `auto_hints_used=false`
  - `hints_count=0`
- `evidence_validator validate`：`ok=true / warnings=[] /
  blind_evidence=true`
- truth（`data/truth-m32.json`）：
  `positive_truth=3 / tested_truth=2 / tp=2 / fn=0 / recall=1.0 / precision=null`
  - `sub_423160` 是 scenario-only trust，当前 report 集不含它，未测试且不计漏报；
  - 无负例 truth，precision 仍为 `null`。

命中：

| folder | function | 动态结论 |
|---|---|---|
| sub_417280 | `sub_417280` | `dynamic_confirmed` (1) |
| sub_419930 | `sub_419930` | `dynamic_confirmed` (1) |

## 跨固件汇总（同一套当前代码、严格 profile-less）

| 固件 | 结果 | truth |
|---|---|---|
| Tenda AC20 | v33：14 records / 13 positive | tested 14 / tp 13 / fn 1 / recall 0.8571 |
| D-Link DIR-825 Rev.B 2.10WWB01 | v14：4 records / 4 positive | tested 4 / tp 4 / recall 1.0 |
| D-Link DIR-615 C2 3.03RUB21beta06 | v3：2 records / 2 positive | tested 2 / tp 2 / recall 1.0 |
| D-Link M32 A1 1.11B02 | v1：2 records / 2 positive | tested 2 / tp 2 / recall 1.0 |

四台固件均在没有 support profile、runtime profile、auto hints 的 metadata
下走到 accepted→dynamic verdict；common pipeline 的 staged discovery、
repair loop、accepted adapter、动态 POC 与 validator 均复用，没有按 M32
固件名特判。所有 precision 在无负例 truth 时为 `null`，不把 positive 当
全量 recall。

本轮没有新增代码改动；使用的是 Round 34 修复后的 pipeline（远端临时文件
sudo 清理、空写入快速失败、httpd 启动参数回退）与 `_guess_server_args`
相关的通用逻辑。

## 6 case 与全量测试

- 6 case：Round 22（当前代码）**21/22**，6 个 `case_runner` 全部 `rc=0`；
- 全量测试：`Ran 765 tests / OK (skipped=4)`（设置
  `MANGO_AC20_BINARY`；未设置时 skipped=5）。

## 证据

- `docs/evidence/2026-12-29-m32-strictblind-v1/`
  - `result.json`、`accepted-adapter.json`、`validate.json`、`truth.json`
  - `pipeline.log`、`repair.json`
  - `remote-dynamic/sub_417280/dynamic.json`、`dynamic.md`
  - `remote-dynamic/sub_419930/dynamic.json`、`dynamic.md`
