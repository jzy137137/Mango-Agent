# Greenhouse roadblock→intervention catalog（第一步）

日期：2026-12-26。目标：把 Greenhouse（USENIX Security 2023）的
user-space single-service rehosting interventions 借鉴到 Mango。

## 来源（实际读过的开源代码）

- 仓库：<https://github.com/sefcom/greenhouse>（default branch `master`）
- `Greenhouse/gh.py`：patch loop、`setup_cl_args`、full-system fallback、
  no-daemon flags、子进程/线程 roadblock
- `Greenhouse/backend/Planter.py`：
  - `Fixer.initial_setup / setup_devfiles / remove_reboots / propgate_contents`
  - `Planter.transplant`（missing dir/file/library、webroot、cert）
  - `Planter.setup_cl_args`（port/config/webroot/cert arguments）
  - `Planter.add_interfaces / parse_ips / parse_ports`
  - `Planter.check_cwd`
- GitHub raw 文件已下载到 `runs/third_party/greenhouse/`（不进 git，仅本地参考）

论文摘要说明它是 qemu-user 的 single-service rehosting（不是 full-system），
并报告 2,841 / 7,140 ≈ 39.7% 可自动 rehost，这作为基线期望。

## 落地产物

- `mango/dynamic/runtime_interventions.json`：17 条 roadblock→intervention 目录
- `mango/dynamic/runtime_interventions.py`：
  - `load_interventions()` / `get_intervention()` / `by_roadblock()`
  - `validate_interventions()`（检查字段、重复 id、step kind 合法性）
  - `coverage_summary()`
  - `prompt_digest()`：紧凑 roadblock|mode|step_kinds|support 摘要
- `tests/test_runtime_interventions.py`：6 个测试（含与 AdapterExecutor 的
  step_* 实际方法名对齐检查）

## 覆盖概况

17 条：**7 full / 7 partial / 3 gap**；mode：13 fulfill / 4 bypass。

full：
- missing_directory → mkdir
- missing_file → write_text/copy_file/copy_host_file
- missing_library → copy_file/copy_host_file
- missing_certificate → copy_host_file/write_text
- missing_network_interface → ensure_dummy_interface/wait_port
- reboot_shutdown_script → write_text/copy_host_file
- webroot_ro_not_materialized → copy_tree

partial：
- missing_nvram_value / missing_webroot / missing_runtime_arguments
- daemon_fork_or_blocking_foreground / blocking_wait_or_premature_exit
- device_file_missing / multi_process_or_threading

gap（接下来要处理）：
- wrong_working_directory（AdapterExecutor.start_process 没有 cwd 字段）
- dev_proc_path_assumption（没有 /ghdev、/ghproc 路径重定向）
- fullsystem_derived_runtime_config（FirmAE full-system fallback，当前不走）

## 第二轮（cwd gap 已补）

- `AdapterExecutor.step_start_process` 现支持可选 `args.cwd`
- 实现：Python `preexec_fn` 里 `os.chroot(rootfs)` + `os.chdir(cwd_in_chroot)`，再直接 exec `/qemu-*-static`
  （GNU `chroot --skip-chdir` 只在 NEWROOT 是 `/` 时才允许，实测不可用）
- preflight 会检查 cwd 目录是否存在
- `GH-09-server-cwd` 从 gap → full（`step_kinds: ["start_process"]`）
- 测试：cwd mock 测试 4 个 + catalog 6 个；全量 545 passed / 4 skipped
- VM 真实验证：cwd=/tmp 下 `/bin/pwd` 输出 `/tmp`
- 仍剩 2 gap：`dev_proc_path_assumption`、`fullsystem_derived_runtime_config`

## 下一步（goal 仍 active）

1. 把 catalog 的 digest 接入 `deepseek_analyst` 的通用提示（可选开关，先测量 tokens）
2. 把 adapter_executor 的 step kind 映射补上 gap 里的 cwd/ghdev 至少一个
3. 把 `_auto_repair` 里的具体 auto-repair 规则与 intervention id 关联，形成
   `failure_signature → intervention` 的可审计记录
4. 用六系列 strict regression 验证无回归
5. 后续再做 FirmCure 的 Manager/专家拆分、repair history、失败签名 KB


## 第三轮（prompt digest 接入）

- `SYSTEM_PROMPT` 增加 `GREENHOUSE-DERIVED ROADBLOCK -> INTERVENTION DIGEST`
  （只含非 gap 条目；约 +300 prompt tokens）
- step schema 增加 `start_process{argv,env?,cwd?}`
- 测试 547 passed / 4 skipped
- 6 系列 strict regression（fresh rootfs, compact 12000）仍 **6/6 accepted**，
  但成本略升（AC68U 4c/13,412，DIR825 5c/15,181，DIR816L 5c/14,878，
  Tenda 4c/13,511，Edimax 5c/15,002，DIR615 2c/6,204）
- 证据：`docs/evidence/2026-12-27-greenhouse-promptdigest-regression/`


## 第四轮（auto-repair reason 审计映射）

- `DeepSeekAnalyst` 每次 submit 事件新增 `auto_intervention_ids`
  （同时进入 model 看到的 compact result）
- `intervention_ids_for_auto_reason()` 把实际 auto_notes 映射到 catalog：
  - add_empty_dev_nvram → GH-13-device-files
  - auto_copy_openssl_cnf → GH-02-missing-file
  - resolve_executable_* → GH-02-missing-file
  - convert_chroot_exec_to_start_process → GH-10-daemonize
  - repair_var_as_directory → GH-01-missing-directory
  - 未匹配的 (raise_wait_port_timeout_40 / endpoint_fallback / qemu argv 等) 明确返回 []
- 全量 548 passed / 4 skipped；DIR-816L smoke accepted


## 第五轮（repair_loop 失败签名 / history）

- `repair_loop.failure_signature(result)`：基于 status/failed_action/step_kind/detail 的稳定签名
- `AutoRepairLoop.repair_history` + trace 的 `failure_signature` / `repeated_signature`
- `build_repair_messages(..., previous_repairs, signature_repeated)`：带最近 5 条历史、重复签名警告
- repair prompt 增加 "每次只改一个点" 纪律 + Greenhouse digest
- 全量 551 passed / 4 skipped
