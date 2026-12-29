# Fresh listener identity 与真实 init-probe 修复闭环（第六轮）

日期：2026-12-29。第五轮用重放 blocker 验证了确定性干预；这一轮完成两件事：
把 wait 的 listener 从“某个端口开着”收紧为“本次 probe 新建的 listener”，
并在真实 init probe + AutoRepairLoop 中跑通确定性设备占位的端到端路径。

## 这轮实现了什么

### 1. fresh listener 与 owner 身份

`wait_for_runtime` 新增 `baseline`：

- 端口条件支持 `fresh_listener=true`；
- 只有不在 baseline listener 集合中的 listener 才算满足；
- baseline 比较键包含 protocol、address、port、inode；
- 每个 wait condition 的 `matched_listeners` 会记录匹配 listener 的：
  - protocol/address/port/inode；
  - owner PIDs；
  - owner 的 PID、start time、target binary、binary SHA；
- `InitRuntimeRunner` 在所有端口 wait 条件上默认设置 `fresh_listener=true`，
  并把 init 开始前的 baseline snapshot 传进去。

因此现在不会把 probe 开始前就在同一端口监听的旧 listener 当成“init 成功
启动目标服务”。这是一个实质性推进，但仍不是完整 service-identity 校验：
尚未强制 expected target binary/SHA 与 listener owner 一致。

### 2. 真实 init probe 的端到端修复

AutoRepairLoop 新增/验证的真实流程：

1. 受控 adapter 首次执行并 acceptance 失败；
2. 直接调用 `run_with_snapshot` 运行真实 `InitRuntimeRunner`；
3. 真实 init 链跑在 M32 临时副本上，得到 compact blockers；
4. 找到安全可执行的 `/dev/mf_dev` device-file placeholder；
5. 自动在 main `start_process` 前插入单个 `write_text("/dev/mf_dev", "")`；
6. 第二轮 adapter 执行同一 acceptance，通过并 accepted；
7. LLM 没有被调用。

这个测试没有使用重放 blocker 回调，而是真正执行了 init probe。adapter 仍是
受控最小 adapter（`/bin/sh -c true` + `file_exists /dev/mf_dev`），不是完整
固件业务服务，但已经验证了真实 probe → blocker → deterministic repair →
snapshot-protected attempt → formal acceptance 的链路。

真实 M32 副本探针在 30 秒 settle 中得到：

- 10 条 blocker：
  - 5 条 kernel_or_driver tier B；
  - 5 条 device_or_kernel A_or_B；
  - 其中包含 `/dev/mf_dev`、`/dev/mtd3`、`eth0.1`、`eth0.3`、`eth0.4` 等；
- 同时存在 `hnat`、`generic netlink`、`Function not implemented`、
  8021q/VLAN、`/lib/modules`、mount failure 等 tier B 边界；
- 自动插入的 `/dev/mf_dev` 被第二次 acceptance 验证成功；
- 12 个挂载由 init runtime 释放，snapshot 恢复。

这说明：**确定性单点干预 + AutoRepairLoop + 真实 init probe 的主路径已经
跑通**；但完整固件业务 adapter 和 LLM 后续修复还没在这个真实失败场景里
闭合。

## 验证结果

- Windows 全量：`Ran 830 tests / OK (skipped=6)`；
- VM（POSIX）定向：`119 tests / OK`；
- 6 case 未重跑；本轮改动没有进入 `case_runner` / `auto_loop` 的实际执行路径；
- 证据：
  - `docs/evidence/2026-12-29-firmcure-real-probe/repair-real-probe-summary.json`
  - `docs/evidence/2026-12-29-firmcure-real-probe/repair-real-probe-check.py`
  - `docs/evidence/2026-12-29-firmcure-real-probe/windows-full-test.log`
  - `docs/evidence/2026-12-29-firmcure-real-probe/vm-targeted-tests.log`

## 仍然缺什么

1. **第 6 轮结束时完整 service identity 未完成**：第 7 轮已加入 expected
   path/SHA 匹配；仍未把身份纳入动态 HTTP 请求与最终验收裁决，详见
   `docs/2026-12-29-Expected-Service-Identity.md`。
2. **LLM 后续修复未在真实失败 adapter 上闭环**：确定性设备占位成功路径已跑
   通；如果 deterministic 步骤失败，LLM 使用缓存 init probe 的后续修复仍需
   真实验证。
3. **设备占位可能被 devtmpfs 覆盖**：完整 init 流程若挂载 devtmpfs，预先写入
   rootfs `/dev` 的文件会被隐藏。
4. **真实业务 adapter 尚未自动化**：当前 M32 检验用的是受控最小 adapter +
   真实 init probe；还没有把真实的失败 httpd/auth adapter 接入同一路径。
5. **tier B 仍无整机执行层**：generic netlink/VLAN/hnat/kernel modules 只会
   输出 `escalate_tier_b`，没有 fwmap 式 reference board/qemu-system 控制组。
6. **没有 PID1 / PID namespace**，网络接口/sysctl/kernel 状态未清理。
7. **conditions digest 仍缺 probe 配置与 fresh 语义**：wait timeout、
   max_commands、settle、fresh_listener 尚未进入 canonical conditions。
8. **FirmAgent fuzzing/taint 仍未开始**。

下一轮优先补 expected service identity 的强制校验与真实业务 adapter 的
deterministic/LLM 失败路径；同时开始为 tier B 建立独立的整机/参考板执行层。
