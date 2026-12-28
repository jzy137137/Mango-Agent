# FirmCure 三段式落地：structured_context -> minimal startup plan -> Composer/Repair

日期：2026-12-28。

## 已实现

1. **启动脚本分类**
   - 保留既有 `service_critical | hardware | neutral` 分类
   - 修了 `export PATH=...` / `PATH=...` 被 `ath` 关键字误判 hardware 的问题（环境赋值现为 neutral）
2. **最小启动计划 + suppression manifest**
   - `structured_context.build_minimal_startup_plan()`：删除注释/hardware 行，按原顺序保留 service-critical + neutral；
     生成 `structured_context.minimal_startup_plan` 与 `.minimal_startup_script`
   - 计划带 `kept_lines / suppressed_lines / suppression_manifest / execute=false`；是给 LLM 的启发式计划，不直接执行
3. **真正消费（不再只是 JSON）**
   - `AdapterComposer.compose` 的 payload 增加 `startup_plan`（minimal_startup_script + service_critical + suppression_manifest）
   - `build_repair_messages` 的 system 明确使用 startup_plan；user 加 startup_plan（含 minimal_startup_script alias）
4. **三台 staged 样本的生成结果**
   - DIR825: kept 5 / suppressed 1，脚本含 mount、export PATH、`rc init &`
   - M32: kept 14 / suppressed 0
   - Tenda: kept 26 / suppressed 20
   - evidence: `docs/evidence/2026-12-28-firmcure-minimal-plans.json`

## 验证

- 全量测试：**646 passed / 4 skipped**（含 minimal plan / export PATH / repair prompt 消费测试）
- M32 pipeline v9（不传 host/acceptance/hints 文件）：
  - auto hints 10，auto acceptance http_status 200
  - attempt1 preflight_failed → attempt2 step_failed → attempt3 accepted
  - effective dynamic host 192.168.123.254
  - dynamic_done：2 records / 1 positive
  - evidence: `docs/evidence/2026-12-28-new-firmware-pipeline-m32-v9/`

## 尚未做 / 注意

- 分类仍是确定性关键词启发式，不是 FirmCure 的完整 Adaptive Perception Inference；还没有 LLM 逐行分类
- minimal script 只是候选计划，不直接 execute；控制流内删除 hardware 行略显粗糙，仍可能需修复
- 还没跑 Tenda after plan，6 case 尚未在本轮变更后重跑（full suite 646 pass）
- 下一步可按 FirmCure/Greenhouse：把 suppression 行在被证明必需时从 manifest 恢复，并积累 repair history 去重。


## 追加：repair dedup/change tracking（2026-12-28）

见 `docs/2026-12-28-FirmCure-Repair-Dedup.md`：重复 adapter 提前停、每次改动的 changed_fields/actions/single_point 记入 repair_history。
