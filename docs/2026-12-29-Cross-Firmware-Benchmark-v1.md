# 跨固件 benchmark v1（截至 2026-12-29）

日期：2026-12-29。

本表把当前通用代码在不同固件上的结果分开记录。**strict profile-less**
一律使用：

```text
--no-support-profile --no-runtime-profiles --no-auto-hints
```

## strict profile-less 结果

| 固件 | 结果 | truth tested / tp / fn | recall on tested | 证据 |
|---|---|---|---|---|
| Tenda AC20 | v33：14 records / 13 positive | 14 / 13 / 1 | 0.9286 | `docs/2026-12-29-AC20-Binary-Caller-Companions-And-Sscanf-Control-Escapes.md` |
| D-Link DIR-825 Rev.B 2.10WWB01 | v14：4 / 4 | 4 / 4 / 0 | 1.0 | `docs/2026-12-29-DIR825-Strict-Blind-v14-Cross-Firmware.md` |
| D-Link DIR-615 C2 3.03RUB21beta06 | v3：2 / 2 | 2 / 2 / 0 | 1.0 | `docs/2026-12-29-DIR615-Strict-Blind-v3-Success.md` |
| D-Link M32 A1 1.11B02 | v1：2 / 2 | 2 / 2 / 0 | 1.0 | `docs/2026-12-29-M32-Strict-Blind-v1-Cross-Firmware.md` |
| Tenda AC18 15.03.05.19 | v3：36 / 7 | 32 / 7 / 25 | 0.2188 | `docs/2026-12-29-AC18-Strict-Blind-v1.md` |

五个结果均为 accepted→dynamic_done、validator `blind_evidence=true`、
`support_profile_used=false / runtime_profiles_used=0 / auto_hints_used=false`。
所有 precision 都因无负例 truth 为 `null`；不把 positive 数量当对未测试
truth 的 recall。

AC18 v3 是首次 strict profile-less 全 36 队列复测（此前只做过 2 队列、使用
runtime_profiles 的 blind heldout）。其 2 个 truth 函数最终 control 为
`no-listener`，相关 4 条链均为 `dynamic_unverified`；按最终 control 有效口径
为 tested 30 / tp 7 / recall 0.2333。主表保留 validator 的 32 作为保守分母，
不把 no-listener 写成 no-crash。

## 6 case 回归（auto_batch 路径，不等同 strict 新 pipeline）

| 回归 | 结果 |
|---|---|
| Round 22（当前代码，pipeline 临时文件清理后） | 21/22，全部 `case_runner rc=0`，仅 DIR-816L `sub_40f700` |
| 全量测试（AC18 strict 之后） | `Ran 770 tests / OK (skipped=4)`（设置 `MANGO_AC20_BINARY`；未设置时 skipped=5） |

证据：`docs/2026-12-29-Six-Case-Regression-Round22.md`。

## 有效负证据 / 待继续

- **Tenda AC15 strict v2（Round 36）**：原“缺 nvram”结论已作废；
  Windows staging 丢失可执行位和 `libz.so.1` soname。Round 39 恢复后
  cfmd 可启动并产生 `/var/cfm_socket`，httpd 日志声明监听 192.168.0.1，
  但 wait_port 仍超时且 cfmd 日志含 segv/reboot；仍未到 dynamic。见
  `docs/2026-12-29-AC15-Strict-Blind-v4-Clean-Partial.md`。
- **DIR-615 strict v1 与 AC15 strict v1**：因 VM 磁盘 100% 满、0 字节
  adapter 写入和旧 root-owned result 残留而无效，已更正；
  DIR-615 v3 已成功 2/2。
- **M60 strict v1 探索**：本地 staging rootfs 由 VM tar 重建，且 M60 需要
  专门 harness；repair 停在 `start_httpd_service` / `reach_authenticated_request`，
  不计入当前 benchmark 的干净结果。
- **R32 strict v1**：本机缺 rootfs，staged discovery 得到 0 文件，未形成
  固件结论。

## 已证明的通用机制

- 盲测开关与 metadata/validator 的 profile-assisted 区分；
- staged facts 驱动的 host/bootstrap/adapter discovery；
- 失败驱动 runtime probe、repair loop、accepted adapter；
- qemu 自动补齐、proc/sys 挂载、report 间服务重启、崩溃后强制重启；
- 远端 adapter/result 的 sudo 清理与空写入快速失败；
- 外部服务已有 cfmd socket 时不再重复启动 cfmd（AC18 v3 修复）；
- 裸 httpd 的 `-h <www> -p <port>` 失败回退；
- 页面 JS 字段、sscanf 形状/控制字符、caller endpoint、MIPS caller
  字面量字段采集、review 候选动态验证。

## 仍未完成

- 通用 cfmd/nvram/mtd runtime 干预（AC15 有效负证据暴露的缺口）；
- strict 外部服务路径在目标崩溃后出现 no-listener/unverified 时的后续控制与
  判词策略（AC18 v3 留下 2 个这样的 truth 函数）；
- 崩溃重启后的 cfmd 进程清理（当前只清新 listener）；
- 负例 truth 集 → 实际 precision；
- 更多架构的 caller/字段采集与更多未见固件；
- M60 等需要专门认证/服务 harness 的固件通用化；
- AC20 C0004 的 truth 标签/版本审计（不作为当前通用性阻塞）。
