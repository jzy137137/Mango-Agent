# strict profile-less 口径审计更正

日期：2026-12-29。

## 结论

线上曾报告的 strict profile-less 结果里，**动态阶段没有保证 profile-less**。
`--no-support-profile` 只作用到 staged discovery / composer；运行
`new_firmware_pipeline` 时，远端 `new_firmware_runner` 没有收到该开关，
`auto_loop.run_for_folder` 又无条件调用 `support_profiles.match_profile()`。
结果 `auto-loop.json` 里仍然有 support profile，pipeline 顶层 metadata 和
validator 却只看了 discovery 阶段，误报 `blind_evidence=true`。

## 直接证据

审计对象是各 strict run 使用的 report 目录中的 `auto-loop.json` /
`environment.profile`。归档：
`docs/evidence/2026-12-29-strict-profile-audit-correction/auto-loop-profiles.json`。

| 历史结果 | report 目录 | auto-loop 文件数 | 动态阶段 profile |
|---|---|---:|---|
| AC20 strict v33 | `/home/vboxuser/ac20-auto-batch-v7/reports` | 14 | 14 × `ac20-httpd` |
| DIR-615 C2 strict v3 | `/home/vboxuser/dir615c2-auto-batch/reports` | 2 | 2 × `dlink-dir615c2-303` |
| DIR-825 Rev.B strict v14 | `/home/vboxuser/new-firmware-dir825/reports` | 4 | 4 × `null` |
| M32 strict v1 | `/home/vboxuser/m32-auto-batch/reports` | 2 | 2 × `null` |
| AC18 strict v3（旧） | `/home/vboxuser/ac18-strict-v1/reports` | 36 | 36 × `tenda-ac18-httpd` |

因此：

- **AC20 v33（14/13）、DIR-615 v3（2/2）和 AC18 v3（7/32）不是有效的 strict
  profile-less 结果**。它们必须从 strict benchmark 中撤回；此前
  `blind_evidence=true` 的结论无效。
- DIR-825 v14、M32 v1 的 auto-loop 未匹配到 profile（`profile=null`），从这份
  证据看没有使用 support profile；但它们的 result 文件产生于动态审计字段
  之前，按新 validator 不能直接重新证明 profile-less，需用当前代码重跑后才
  能恢复正式 strict 标签。
- 新的有效 strict 结果是
  `docs/2026-12-29-AC18-TrueStrict-v1.md`：fresh discovery/repair，动态阶段
  36/36 记录均为 `dynamic_profile=null`、`dynamic_support_profile_enabled=false`，
  validator `blind_evidence=true`。

## 为什么之前没有发现

1. `new_firmware_pipeline._remote_dynamic` 生成的远端命令只传了
   `--accept-live` 等参数，没有向 `new_firmware_runner` 传
   `--no-support-profile`。
2. `new_firmware_runner` 也没有这个参数；它直接调用 `auto_loop`。
3. `auto_loop.run_for_folder` 总是用 binary SHA 匹配 support profile，并用其中的
   service/bootstrap/dynamic defaults 覆盖动态链路。
4. `evidence_validator` 只读取 pipeline metadata 和 staged facts，没有读取
   `new_firmware_runner` 的 records 或 `auto-loop.json` 的动态 profile 证据。
5. `new_firmware_runner` 的动态记录也没有写出动态阶段 profile 审计字段。

## 已修复

- `new_firmware_runner` / `auto_loop` 新增 `use_support_profile` 开关；严格
  pipeline 在 SSH 命令中传 `--no-support-profile`。
- 动态记录新增：
  - `dynamic_profile`：本次 auto_loop 实际匹配的 profile（无则为 null）
  - `dynamic_support_profile_enabled`：动态阶段是否允许匹配 profile
  - 顶层 `dynamic_profiles_used`
- 每个结果文件都要求 strict 记录具备上述审计字段；声称
  `profile_assisted=false` 时，validator 会拒绝缺失审计或任何动态 profile。
- 动态 coverage 恢复：
  - external-service 的首轮 dynamic 之后，增加后置 coverage feedback pass；
  - coverage 复用 adapter 已准备的 `/etc`、`/webroot`、cfmd socket；
  - coverage 在独立 traced service 上 replay `dynamic.json` 的登录
    pre-requests；
  - probe bootstrap + action login 合并；中间 `auth-required` 不再提前结束
    multi-step 登录；
  - 首轮已有 crash positive 时，不再被 no-listener retry 覆盖。
- `new_firmware_runner` 退出时清理 rootfs 内 qemu/cfmd，避免之前残余 10 个
  cfmd 的问题。

## 影响与后续

- 旧 benchmark 的 strict 表必须撤下 AC20 v33、DIR-615 v3，并用
  `docs/2026-12-29-AC18-TrueStrict-v1.md` 替代 AC18 v3。
- 全量 tests 当前为 `Ran 782 tests / OK (skipped=4)`（设置
  `MANGO_AC20_BINARY`）。
- 仍未做的审计性重跑：AC20、DIR-615 和可能未污染但缺动态字段的 DIR-825 /
  M32。只有在新代码下重新得到动态 profile 审计和 validator 通过，才恢复
  strict benchmark 行。
- 这不是“把结果调好”：本轮首先纠正了错误的 blind 标签，随后才是 coverage/
  auth/retry 的通用动态增强。新 AC18 结果仍比旧 profile-assisted baseline
  少 3 个 truth 命中，见 true-strict 文档。
