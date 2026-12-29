# D-Link DIR-615 C2 strict profile-less v3：跨固件成功 2/2

日期：2026-12-29。

> **动态 profile 审计更正**：本页的 pipeline metadata 虽写 profile-less，但其 report
> 目录的 2 个 `auto-loop.json` 均显示动态阶段匹配了
> `dlink-dir615c2-303` support profile。`--no-support-profile` 当时没有传到
> `new_firmware_runner` / `auto_loop`。因此这组 2/2 数字不是 strict profile-less
> 结果，已从 benchmark 撤回，需用真正禁用动态 profile 的 pipeline 重跑。见
> `docs/2026-12-29-Strict-Profile-Audit-Correction.md`。

在修复 VM 磁盘满和远端 adapter/result 临时文件问题后，用当前通用代码对
D-Link DIR-615 C2 3.03RUB21beta06 运行严格 profile-less 完整 pipeline：

```text
--no-support-profile --no-runtime-profiles --no-auto-hints
```

## 结果

- accepted on attempt 1 → `dynamic_done`
- **2 records / 2 positive**
- repair：1 round accepted；0 次模型调用、0 tokens；总耗时 53.3s
- pipeline metadata：
  - `profile_assisted=false`
  - `support_profile_used=false`
  - `runtime_profiles_used=0`
  - `auto_hints_used=false`
  - `hints_count=0`
- `evidence_validator validate`：`ok=true / warnings=[] /
  blind_evidence=true`
- truth（`data/truth-dir615c2.json`）：
  `positive_truth=3 / tested_truth=2 / tp=2 / fn=0 / recall=1.0 / precision=null`
  - 未测试 `get_ping_app_stat` 是 scenario-only truth；其 report 不在本批
    reports 中，不能算漏报；
  - 无负例 truth，precision 仍为 `null`。

命中：

| folder | function | 动态结论 |
|---|---|---|
| sub_411B48 | `sub_411B48` | `dynamic_crash` (1) + `dynamic_no_crash` (1) |
| sub_411EC4 | `sub_411EC4` | `dynamic_crash` (1) + `dynamic_no_crash` (1) |

## v1 失败的真正原因与修复

Round 33 的 DIR-615 v1 在 `start_http_service` 的 `wait_port` 超时，看起来像
runtime repair 能力不足；继续排查发现：

- VM 根文件系统使用率 **100%（30G 用满，0 可用）**；
- 远端固定路径 `/tmp/mango-new-firmware-adapter.json` 被写成 0 字节；
- `adapter_executor` 因 JSON empty 退出，但此前 root 拥有的
  `/tmp/mango-new-firmware-adapter-result.json` 仍残留；
- pipeline 读回旧的 AC15 result，repair 实际在针对旧结果/旧 adapter 循环，
  最终报 `duplicate_adapter`。

因此 Round 33 的 DIR-615 v1 失败**不是有效的固件负证据**；AC15 v1 的同类
失败也受磁盘满和 rootfs 遗留 profile 资产污染，详见各自文档中的更正。

已做的通用修复：

1. VM 清理陈旧快照（`ac15-rootfs.snapshot`、AC20 旧 snapshot 等），释放约
   4.8G；
2. `new_firmware_pipeline` 在每次远端 attempt/dynamic 前用 sudo 清理
   adapter/result/accepted/dynamic 固定临时文件，避免 root-owned 残留；
3. 写入 adapter/accepted 后检查非空并快速失败，避免 JSON empty 后继续读
   旧结果；
4. `repair_loop` 增加确定性 `httpd` 启动参数 fallback：当 `wait_port`
   失败且 start_process 是裸 `httpd` 时，尝试用通用 WWW 目录探针补充
   `-h <www> -p <port>`（仅在失败后回退，不改变成功路径）。

v3 在 attempt 1 就直接 accepted，说明 DIR-615 在磁盘/临时文件正常后不需要
profile 或 hints；新增的 httpd fallback 保留了这类启动参数问题的通用修复。

## 跨固件汇总

当前同一套通用代码的 strict profile-less 成功：

- D-Link DIR-825 Rev.B 2.10WWB01：4/4（v14）
- D-Link DIR-615 C2 3.03RUB21beta06：2/2（v3；truth tested 2/2）
- Tenda AC20：14 records / 13 positive，truth tested 14 / tp 13 / fn 1
  （v33；C0004 的 truth 标签另有外部 CVE/样本审计，不再追标签）

这证明至少三台不同固件能在无 support profile、无 runtime profile、无 auto
hints 下 accepted→dynamic 并产出 positive。

## 6 case 与全量测试

- Round 22（本轮代码）6 case **21/22**，6 个 `case_runner` 全部 `rc=0`；
  DIR-816L 仍只漏 `sub_40f700`；见
  `docs/2026-12-29-Six-Case-Regression-Round22.md`；
- 全量测试：`Ran 765 tests / OK (skipped=4)`（设置
  `MANGO_AC20_BINARY` 运行 MIPS harvester 检查；不设置时 skipped=5）。

## 证据

- `docs/evidence/2026-12-29-dir615-strictblind-v3/`
  - `result.json`、`accepted-adapter.json`、`validate.json`、`truth.json`
  - `pipeline.log`
  - `remote-dynamic/sub_411B48/dynamic.json`、`dynamic.md`
  - `remote-dynamic/sub_411EC4/dynamic.json`、`dynamic.md`
