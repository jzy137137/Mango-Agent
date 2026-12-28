# 新固件动态工具：长期通用化计划

日期：2026-12-28  
目标：从“有 profile/hints 才能跑”走向“未见固件也能自己探测、修复并给可核查 dynamic verdict”。

## 0. 当前基线（必须保持，不许回退）

- 全量测试：653 passed / 4 skipped
- 6 case 回归：21/22 = 95.5%（只漏 sub_40f700）
- 自动闭环证据：
  - DIR-825 heldout：4 records / 0 positive（使用旧自动 hints 的历史结果）
  - M32：2 records / 1 positive（使用旧自动 hints）
  - Tenda AC18 `--no-auto-hints`：2 records / 0 positive，**dynamic_no_crash**（仍用了 runtime_profiles，不算严格的无 profile 盲测）
  - AC20 v4：11 records / 6 positive（全是 dynamic_crash，113.1s）——**用了 SHA 匹配的 ac20-httpd support_profile**，不是无 profile 盲测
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

## 5. 下一步（M1）

先加 profile-less 开关与结果标记，并写一个单元测试；然后重跑 AC20：在没有 support_profile/hints/runtime_profiles 的情况下它应当失败（这才是下一阶段的靶子）。只有能证明“没有借旧 profile”的成功，才计入通用性。
