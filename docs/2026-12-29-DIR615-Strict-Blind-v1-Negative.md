# D-Link DIR-615 C2 strict profile-less v1：负证据（runtime repair 失败）

日期：2026-12-29。

> **Round 34 更正**：v1 的“runtime repair 失败”已确认由 VM 磁盘 100% 满
> 引起：远端 adapter.json 写成 0 字节，且旧的 root-owned result.json 未清除，
> pipeline 读回了旧 AC15 结果。该 v1 结果**不是有效的固件负证据**；清理磁盘并
> 修复临时文件清理后，DIR-615 strict profile-less v3 在 attempt 1 accepted，
> 2 records / 2 positive，truth tested 2/2、recall 1.0。见
> `docs/2026-12-29-DIR615-Strict-Blind-v3-Success.md`。本文件只保留为故障
> 诊断历史。

为继续验证当前通用 pipeline 在第三台固件上的 strict profile-less 路径，本轮
对 D-Link DIR-615 C2 3.03RUB21beta06 运行：

```text
--no-support-profile --no-runtime-profiles --no-auto-hints
```

## 结果

- **stage: `runtime_repair_failed`**
- status: `duplicate_adapter`
- 3 rounds，78.5s 左右；未到 dynamic，没有动态 records
- 两次都在 `start_http_service` 的 `wait_port` 超时
- runtime probe 证据只有 `LAN address evidence: 192.168.0.50`；
  第 1 轮 repair 修改了 actions/probe，第 2 轮相同失败且修改为空，第 3 轮
  duplicate adapter 停止
- 最终 adapter 使用 `ensure_dummy_interface br0 192.168.0.50/24`、
  `start_process /sbin/httpd` 和 `wait_port 192.168.0.50:80`

## 解释

DIR-615 在 6 case 的 `case_runner/auto_batch` 中为 2/2，但该路径使用预先
生成的 reports 和固件适配环境，不等于本次 strict profile-less
`new_firmware_pipeline` 成功。当前 staged/composer adapter 对 DIR-615 的
`/sbin/httpd` 启动没有提供足够的启动参数/环境修复，runtime probe 也没有
定位出具体缺失依赖（只报告了 LAN 地址）；repair 模型未能在两轮内补上。

这是另一条通用负证据：要真正跨固件通用，runtime probing/repair 还需要
更强的服务启动诊断（例如从 init/rc 脚本提取原始 argv/env、确认 qemu/
nvram/mtd/daemon 依赖），不能只依赖 LAN 地址和 `wait_port` 失败。

## 与正面跨固件证据的关系

- 同一当前代码在 DIR-825 strict profile-less v14 上 **4/4**；
- DIR-615 的 6 case auto_batch 2/2 与本次 strict pipeline 失败分开记录，
  不把前者算成 profile-less 新成功；
- AC15 strict profile-less 同样在 runtime repair 阶段失败（缺失 cfmd/nvram
  环境），详见 `docs/2026-12-29-AC15-Strict-Blind-v1-Negative.md`。

## 证据

- `docs/evidence/2026-12-29-dir615-strictblind-v1-negative/`
  - `result.json`、`pipeline.log`、`repair.json`
  - `staged.json`、`proposed-adapter.json`、`discovery.json`
