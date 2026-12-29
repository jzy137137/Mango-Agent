# FirmCure 式单点干预：安全设备占位与复验（第五轮）

日期：2026-12-29。第四轮已经把 init blocker 和候选干预做出来，但候选不会
自动执行。这一轮对一小类明确安全的 user-space blocker 实现了确定性单点
干预：在 AutoRepairLoop 中先自动尝试，再交给 LLM 修复。

## 这轮实现了什么

### 1. 只对安全的设备占位生成确定性步骤

`deterministic_init_steps(blockers, adapter)`：

- 只接受 `kind=missing_path` 且路径以 `/dev/mtd` 或 `/dev/mf_` 开头的
  blocker；
- 每个 loop 最多生成一个步骤；
- 拒绝包含 `..` 的路径；
- 如果 adapter 已有同路径的 `write_text/copy_file/copy_host_file` 则跳过；
- 生成的标准步骤是：

```json
{"kind": "write_text", "args": {"path": "/dev/mf_dev", "text": ""}}
```

为什么只做这一类：

- `/dev/mtd*`、`/dev/mf_*` 缺失是 Mango 历史上已使用的设备占位模式；
- 不自动生成证书、密码、NVRAM 值、配置内容或任意 `/etc` 文件；
- 不把 `/dev/null` 等系统关键设备伪造成普通零字节文件；
- 其余 blocker 仍由 LLM 根据 prompts 中的候选决定。

### 2. AutoRepairLoop 的自动尝试顺序

首次 adapter 失败后，AutoRepairLoop 运行 init probe，得到 compact blockers；
如果：

- 存在安全的确定性步骤；
- 还没有尝试过这个干预；
- 后面至少还有两轮可用（`round_no + 1 < max_rounds`）；

则：

1. 用 `apply_probe_critical_steps` 把 `write_text` 放在主服务启动 action 之前；
2. 在 `repair_history` / `trace` 记录 `init_intervention`；
3. 不调用 LLM，直接进入下一轮 adapter attempt；
4. attempt 仍由原有 snapshot/rollback + acceptance 验证。

如果这次 attempt 接受，修复完成；如果失败，后面的轮次会让 LLM 基于缓存的
init probe 证据继续修复。这样已验证的单点干预不会和 LLM 的其他改动混在
一次变更里。

### 3. init probe 缓存

之前 init probe 只在首次失败的 prompt 有效。现在 AutoRepairLoop 缓存最近一份
compact init probe：

- 后续 LLM 轮次仍可看到 init blockers、listener/进程证据和候选；
- trace/history 仍只把新 probe 计为 probe 事件；
- 缓存的 probe 明确属于临时快照，不是当前仍在运行的服务。

## 真实验证

在 VM 的 M32 rootfs 临时副本上做了一个受控的 AutoRepairLoop 验证：

- adapter 只有一步 `/bin/sh -c true` 和 acceptance `file_exists /dev/mf_dev`；
- rootfs 临时副本确实没有 `/dev/mf_dev`；
- 使用自定义 init_probe 回调返回一个由前一轮真实 M32 探针观测到的
  `/dev/mf_dev` blocker（这是控制组，不代表本次自动跑了完整 init probe）；
- LLM chat 被设置为“被调用就报错”，因此整个修复不依赖模型。

结果：

- 第 1 轮：adapter 执行成功但 acceptance 失败；
- 自动插入 `write_text("/dev/mf_dev", "")`，并记录
  `init_intervention`；
- 第 2 轮：同一 adapter 复验，acceptance 通过，`status=accepted`；
- chat 调用次数为 0；第 2 轮不再是 LLM 修改，而是确定性干预；
- 说明安全设备占位可以作为单点 user-space 干预被尝试并被正式 acceptance
  复验。

这是机制验证，不是完整新固件修复验收：adapter 是受控最小 adapter，
init probe 回调用的是先前真实 blocker 的重放。

## 验证结果

- Windows 全量：`Ran 828 tests / OK (skipped=6)`；
- VM（POSIX）定向：`117 tests / OK`；
- 6 case 未重跑；本轮改动没有进入 `case_runner` / `auto_loop` 执行路径；
- 证据：
  - `docs/evidence/2026-12-29-firmcure-intervention/repair-intervention-summary.json`
  - `docs/evidence/2026-12-29-firmcure-intervention/repair-intervention-check.py`
  - `docs/evidence/2026-12-29-firmcure-intervention/windows-full-test.log`
  - `docs/evidence/2026-12-29-firmcure-intervention/vm-targeted-tests.log`

## 仍然缺什么

1. **自动干预范围很窄**：只有 `/dev/mtd*`、`/dev/mf_*` 零字节占位，尚无其他
   user-space blocker 的确定性执行。
2. **设备占位可能被 devtmpfs 覆盖**：完整 init 流程若重新挂载 devtmpfs，
   预先写入 rootfs `/dev` 的文件会被隐藏；这类情况仍需要 runtime 挂载后/
   设备层干预。
3. **没有与 runtime_probe_agent 的候选统一去重**；当前只是复用了
   `apply_probe_critical_steps` 的插入机制。
4. **第 5 轮结束时完整 AutoRepairLoop + 真实 init probe + 真实失败 adapter
   的闭环还没端到端跑完**：第 6 轮已用真实 init probe + 受控 adapter 跑通
   确定性设备占位路径，但还没有让 LLM 在真实失败 adapter 上完成后续修复；
   详见 `docs/2026-12-29-FirmCure-Real-Probe-E2E.md`。
5. **第 5 轮结束时 service identity 仍未成为 wait 门槛**：第 6 轮已加入
   fresh listener 与 matched owner 证据，但仍未强制匹配期望 binary/SHA。
6. **没有 PID1 / PID namespace**，网络接口/sysctl/kernel 状态未清理。
7. **tier B 仍未接入整机实验层**：目前只输出 `escalate_tier_b`，还没有
   fwmap 式 reference board/TinyEMU 或 qemu-system 控制组。
8. **conditions digest 仍缺 probe 配置细项**：wait timeout、max_commands、
   settle、日志 capture 长度未进入 canonical conditions。

下一轮应把自动干预和真实 init probe 放进同一失败路径，验证真实 failing
adapter 的自动尝试、回滚、LLM 后续修复；并开始为 tier B 建立整机/参考板
的独立执行层，而不是继续在 qemu-user 里堆 adapter 步骤。
