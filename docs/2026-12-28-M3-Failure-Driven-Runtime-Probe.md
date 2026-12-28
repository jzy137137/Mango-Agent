# M3：失败驱动 runtime probe 接入 repair loop

日期：2026-12-28（Round 7）。

## 目标与缺口

`runtime_probe_agent.py` 早就具备从 rootfs/init 推导 qemu、daemon、LAN、
mtd/nvram/cfmd 候选步骤的能力，但 AutoRepairLoop 从未调用它；repair prompt
只有静态的 Greenhouse digest。另一方面 failure blocker 也没有 qemu arch、
ELF loader、mtd/nvram/cfmd 专用分类。

本轮补的是 **失败驱动 + 可审计 + 不冒充真值** 的接线。

## 实现

### 1. failure blocker 分类扩展

`mango/dynamic/runtime_blockers.py` 现在能识别：

- `qemu_arch_mismatch`：`Invalid ELF image for this architecture`
- `missing_loader`：引号包住的 `/lib/ld-uClibc.so.0: No such file...`
- `missing_mtd_device`：`Unable to open device (/dev/mtdblock/...)`
- `missing_nvram_device`：`/dev/nvram` 不可打开
- `missing_cfmd_socket`：`/var/cfm_socket` 不可用
- 原有的 `missing_path` 正则也支持 qemu 常见的单/双引号路径

`analyst_roles.py` 把 qemu/loader/mtd/nvram 分到 `EnvironmentExpert`，
cfmd socket 分到 `ProcessExpert`，并更新了 specialist guidance。

### 2. probe 只在有 blocker 的失败后运行

`repair_loop.runtime_probe_for_failure(rootfs, staged, result)`：

- 只有 `diagnose_fault(result)["blockers"]` 非空才调用
  `probe_runtime_profile`；acceptance failure 没有 blocker 时不扫 rootfs；
- 结果包含 `trigger`（fault_types / specialist / blockers）、`evidence`、
  `probe_steps`、`notes`、`host_assets`，并显式带 caveat：
  **deterministic rootfs-derived candidates; not verified ground truth**；
- 注入 repair prompt 的 `runtime_probe`，同时保存到
  `repair.json.trace[].runtime_probe` 和 compact
  `repair_history[].runtime_probe`；
- 不自动执行 probe steps，不覆盖 evaluator 的 acceptance；由模型在
  `REPAIR MODE` 里只选最小必要的一步。

`build_repair_messages` 的系统 prompt 也明确：probe 只是候选，不是真值。

### 3. SSH 模式的 probe 根文件系统固定为 host rootfs

SSH pipeline 给 `AutoRepairLoop` 的 `rootfs` 是 VM 上的 remote rootfs；host
侧 probe 读取这个路径会 `is_dir()==False` 而静默跳过（Round 7 开发中实际
踩到）。新增 `probe_rootfs` 参数：

- `AutoRepairLoop` 的 attempt/remote 执行仍用原 `rootfs`；
- probe 用 `probe_rootfs`；
- `run_ssh_pipeline(..., probe_rootfs=rootfs)` 传 host 侧本地 rootfs。

另外 `runtime_probe_agent` 会优先使用 rootfs 已有的
`/lib/libnvram_shim.so` 生成 `QEMU_SET_ENV=LD_PRELOAD=...`，不再要求
asset root 复制；`MANGO_PROBE_ASSET_ROOTS`（os.pathsep 分隔）可用于显式
提供 host asset roots。

## 真实 AC20 证据

### 离线回放 AC20 v4 的 `wait_port 127.0.0.1:80` 失败

`runtime_probe_for_failure` 在本地 AC20 clean rootfs 上生成
`probe-cc08a424b1`：

- trigger：`fault_types=["waiting_port"]`，specialist `NetworkExpert`，
  blocker `tcp:127.0.0.1:80`
- evidence：`/etc_ro`、`/webroot_ro` copy hints；
  `LAN address evidence: 192.168.0.1`
- probe steps：`ensure_dummy_interface br0 192.168.0.1/24`、
  `start_process /bin/httpd`、`wait_port host=192.168.0.1`、
  `GET /main.html`

归档：`docs/evidence/2026-12-28-runtime-probe/ac20-v4-failure-probe.json`。

### 真实 strict profile-less AC20 v8

新建 clean VM rootfs `/home/vboxuser/ac20-rootfs-clean-20261228d`，
flags `--no-support-profile --no-runtime-profiles --no-auto-hints`：

- attempt1：`start_httpd` / wait_port 失败；trace 记录
  `runtime_probe` id `probe-cc08a424b1`，fault_types=`["waiting_port"]`，
  6 个候选步骤；
- attempt2：**accepted**；
- dynamic host 自动为 `192.168.0.1`；
- **dynamic_done，11 records / 7 positive，122.6s**；
- metadata：`support_profile_used=false`、`runtime_profiles_used=0`、
  `profile_assisted=false`、`auto_hints_used=false`、`hints=0`。
- 没有传 truth；事后离线 truth：tested 11 / tp 7 / recall 0.6364，
  precision `null`（无负例 truth）。
- M4 validator：`ok=true`、`blind_evidence=true`、11 records / 7 positive。

注意：runtime probe 不是 support profile，不需要打开 profile/hints；它在
blind run 中仍然可用，并且触发证据保存在 `repair.json`，而不是伪装成
ground truth。

## 验证

- targeted：39 tests（runtime blockers / analyst / probe agent / repair loop /
  SSH pipeline plumbing）
- 全量：**686 passed / 4 skipped**
  （`runs/unittest-round7-runtime-probe-full.txt`）
- 归档：
  - `docs/evidence/2026-12-28-ac20-strictblind-clean-v8/`
  - `docs/evidence/2026-12-28-runtime-probe/ac20-v4-failure-probe.json`
  - `docs/evidence/2026-12-28-m4-evidence-validator/v8-validate.json`
  - `docs/evidence/2026-12-28-m4-evidence-validator/v8-truth.json`

## 6 case 回归（Round 7）

本轮按顺序一次性重跑全部 6 case：**21/22 = 95.5%**，只有 `sub_40f700` 漏报。
结果与日志归档在
`docs/evidence/2026-12-28-six-case-regression-round7/`；结束后无残留 80 监听。

## 仍未完成

- probe 候选目前由模型选择性采用，不是自动执行/自动验证；
- mtd/nvram/cfmd 的 host asset donor 发现仍依赖 `MANGO_PROBE_ASSET_ROOTS`，
  尚无默认资产目录；
- Greenhouse 干预目录中的若干项仍是 `partial`/`gap`，本轮只强化了
  failure→probe→prompt→trace 的闭环。
