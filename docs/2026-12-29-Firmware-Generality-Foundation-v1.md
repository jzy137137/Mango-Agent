# 固件通用性地基 v1：执行收据、条件等价性与 rootfs 体检

日期：2026-12-29。目标来自 Greenhouse / FirmCure / Firmwell / FirmAgent
四篇论文和 fwmap 的工程机制。本轮没有继续磨某个固件的 payload，也没有把它
写成“已经固件通用”；实现的是后续 Firmwell 式运行时引擎必须依赖的三个底座。

## 结果摘要

| 底座 | 实现位置 | 本轮效果 |
|---|---|---|
| 离线执行号 / 收据 / 幂等导入 | `mango/observation/offline.py`、`offline_runner.py` | 每次 VM 执行有独立 `execution_id`；同号同结果只导入一次；同号不同结果直接拒绝 |
| 运行条件等价性 | `mango/dynamic/run_conditions.py`、`new_firmware_runner.py`、`new_firmware_pipeline.py` | 新结果记录 binary/adapter/qemu/profile/coverage/hints/auth 等条件并计算 digest；比较区分 same_verified / conditions_differ / unknown_conditions |
| rootfs 解包体检 | `mango/dynamic/rootfs_preflight.py`、`new_firmware_pipeline.py` | 发现 0 字节库/可执行文件、断符号链接、缺执行位等 staging 问题，写入 `rootfs-preflight.json` |

## 1. 离线执行收据（fwmap 借鉴）

旧流程的 `offline.attach_result` 按 `bundle_id` 更新结果：同一 bundle 重复执行
可能覆盖结果，旧的 `result.tar.gz` 也缺少可追踪的执行身份。本轮补成：

1. packer 在 export 记录里写入 `bundle_manifest_sha256` 和
   `execution_contract: 2`。
2. VM runner 每次运行生成独立 `execution_id`，格式为
   `exec-<UTC时间>-<uuid16>`，并把 `bundle_manifest_sha256`、
   `runner_version`、起止时间写入 result manifest。
3. host attach 校验 `run_id`、`task_sha256`、profile、bundle manifest
   digest 和 `execution_id`。结果保存到
   `offline/results/<bundle_id>.<execution_id>.tar.gz`，不会再被同 bundle 的
   另一次执行覆盖。
4. 收据保存到 `offline/executions/<execution_id>.json`，包含
   `bundle_id`、`task_sha256`、`bundle_manifest_sha256`、`result_sha256`、
   `result_path`、导入次数和重复次数。
5. 同一 `execution_id` 重复导入同一结果返回 `duplicate`，不重复写报告；
   同一 `execution_id` 但 `result_sha256`、`bundle_id`、task 或 manifest
   不同则在复制/导入前抛出冲突。
6. 兼容旧 bundle：没有 `execution_contract` 的旧结果允许继续 attach，但执行号
   由结果 tar 摘要派生为 `legacy-<result_sha256前24位>`，并标记
   `execution_id_source=derived_from_result_sha256`，不伪装成新的受控执行。

验证：`tests/test_offline.py` 覆盖新结果 roundtrip、重复 attach、同号不同结果
冲突、旧结果兼容。

## 2. 运行条件等价性（防止再次把不同条件放在同一张表）

这轮之前已经出过一次严重问题：`--no-support-profile` 没有传到动态阶段，
旧 AC20 / DIR-615 / AC18 的“strict”结果实际使用了 support profile。单看一个
`blind` 或 `strict` 字段不够，必须把执行条件本身写成可比较的数据。

新增 `mango/dynamic/run_conditions.py`，新动态成功结果会带：

```json
{
  "schema": "mango-run-conditions/1",
  "canonical": {
    "tier": "qemu-user-chroot",
    "arch": "mips",
    "binary_sha256": "...",
    "adapter_sha256": "...",
    "service": {"host": "...", "port": 80},
    "dynamic": {
      "support_profile_enabled": false,
      "profiles_used": [],
      "coverage_feedback_enabled": true,
      "auto_endpoint": true
    },
    "auth": {"pre_requests_count": 0, "pre_requests_sha256": "..."},
    "runtime": {"qemu_versions": ["..."], "timeout": 4.0, "max_payloads": 6},
    "inputs": {
      "hints_used": false,
      "hints_source": null,
      "support_profile_used": false,
      "runtime_profiles_used": 0,
      "profile_assisted": false
    }
  },
  "digest": "...",
  "missing": []
}
```

`run_conditions.compare_results(a, b)` 返回：

- `same_verified`：双方上述条件均有记录且相等；
- `conditions_differ`：有过已记录的条件不同，例如动态 profile 开关、coverage、
  hints、auth pre-requests、adapter 或 qemu 版本不同；
- `unknown_conditions`：关键条件未记录，不能当作相同。

也可以用命令行比较两个结果文件：

```text
python -X utf8 -m mango.dynamic.run_conditions a/result.json b/result.json
```

退出码分别为 0 / 2 / 3（same_verified / conditions_differ /
unknown_conditions）。

新结果由 `new_firmware_runner` 的三个 `dynamic_done` 返回路径写入执行条件，
`new_firmware_pipeline` 再把发现阶段的 hints / support_profile /
runtime_profiles / profile_assisted 合并进去并重算 digest。

**旧结果不能被追认为 same_verified。** 用 AC18 true-strict v1 的
`result.json` 与自身比较，状态是 `unknown_conditions`，缺失项包括
`binary_sha256`、`adapter_sha256`、`qemu_versions`、timeout/max_payloads、
auth digest 等；它仍是历史 strict 证据，但不能通过新的条件门禁。

## 3. rootfs 解包体检（fwmap 借鉴）

新增 `mango/dynamic/rootfs_preflight.py`，检查根目录是否存在、标准目录缺失、
0 字节共享库、0 字节可执行候选、0 字节 kernel module、断符号链接、符号链接
越出 rootfs、ELF/shebang 缺少执行位。POSIX 上才检查执行位；Windows 上明确
写 `checks_supported.execute_bits=false`，不会把平台限制伪装成检查通过。

`new_firmware_pipeline` 在开始 discovery 前运行并写入
`rootfs-preflight.json`，最终 dynamic 结果里也带 `rootfs_preflight`。它是
**观察与证据**，当前不自动阻断后续修复，因为补库、补目录本身正是 repair
loop 的工作；但以后发现 0 字节关键库或整个 rootfs 解包坏掉时，可以据此把
环境失败和固件失败分开记账。

## 验证

- Windows 全量：`Ran 795 tests / OK (skipped=6)`，设置
  `MANGO_AC20_BINARY=D:\chatgpt\ac20-reference\squashfs-root\bin\httpd`。
  两个 symlink 测试在 Windows 跳过。
- VM（Ubuntu/POSIX）定向：`tests.test_offline`、`tests.test_run_conditions`、
  `tests.test_rootfs_preflight`、`tests.test_new_firmware_pipeline` 共 27 个
  测试全部通过，symlink 与执行位分支实际执行。
- 本轮没有重跑 6 case 动态回归：改动没有进入 `case_runner` / `auto_batch`
  路径；上一轮的 21/22 仍是独立回归记录，不能拿本轮单元测试替代它。

测试日志：`docs/evidence/2026-12-29-foundation/windows-full-test.log`、
`docs/evidence/2026-12-29-foundation/vm-posix-tests.log`。

## 仍然缺什么

1. **Firmwell 式运行时引擎尚未实现**：还没有真正的多进程 init 执行器、进程树
   与阻塞进程定位、根因修复和快照回滚。本轮只是把证据底座做硬，没有把
   Slate/procd/ubus 这类运行时问题解决。
2. **条件门禁还没接进 benchmark 自动化表**：模块和 CLI 已存在，下一步应让
   benchmark 生成器强制拿 `compare_results` 判定后再允许同表比较。
3. **执行收据目前只覆盖 offline observation bundle**：主
   `new_firmware_pipeline` 的远程动态结果还没有独立的 host 执行收据/幂等
   attach；那是下一轮应补的同类机制。
4. **rootfs 体检还不是硬门禁**：后续需要区分“staging 损坏”“自动可修复”
   “固件运行时依赖缺失”，否则 warning 会淹没真实 blocker。
5. 目前依然只有 AC18 true-strict v1 是正式通过动态审计的 strict 结果；
   新条件字段只对新运行生效，旧结果不能倒推。

下一步主线仍是 Firmwell 式运行时：把 init/进程/资源依赖变成可观测、可干预、
可回滚的状态机，再用本轮的执行收据和条件 digest 作为验收证据。
