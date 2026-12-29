# Tenda AC15 strict profile-less v1：负证据（runtime repair 失败）

日期：2026-12-29。

> **Round 34 更正**：本 v1 运行时 VM 磁盘也已 100% 满，远端 adapter/result
> 存在 0 字节写入和旧 root-owned 结果残留；且所用 rootfs 带有历史 profile
> 遗留的 nvram/shim 资产。因此本文件只能作为环境故障与污染记录，**不能**作为
> AC15 不能 strict profile-less 运行的结论。见
> `docs/2026-12-29-DIR615-Strict-Blind-v3-Success.md` 对根因与修复的说明。
> Round 36 已在干净 rootfs 上重跑 strict v2：`/bin/httpd` 与
> `/bin/cfmd` 都在 shim/nvram 缺失时 rc=1 退出，未到 dynamic；这是有效的
> 干净负证据，见 `docs/2026-12-29-AC15-Strict-Blind-v2-Clean-Negative.md`。
> **Round 39 再更正**：该 v2 rc=1 实际由 Windows staging 丢失可执行位和
> `libz.so.1` soname 造成；恢复后 cfmd 可启动、cfm_socket 出现、httpd 声明
> 监听，但 wait_port 仍超时（cfmd 有 segv/reboot 日志）。见
> `docs/2026-12-29-AC15-Strict-Blind-v4-Clean-Partial.md`。

为验证当前通用 pipeline 在第三台固件上也能走到 accepted→dynamic，本轮对
Tenda AC15 运行了严格 profile-less：

```text
--no-support-profile --no-runtime-profiles --no-auto-hints
```

## 结果

- **stage: `runtime_repair_failed`**
- status: `duplicate_adapter`
- repair：3 rounds，78.5s；未到 `dynamic_done`，没有动态 records
- 失败点：`start_http_service` 的 `wait_port` 超时
- runtime probe 证据：
  - `daemons referenced by server: cfmd`
  - `LAN address evidence: 192.168.0.1`
  - `init/profile cp hint: /etc_ro`、`/webroot_ro`
- 第 1 轮模型修改了 `actions`/`probe`，第 2 轮相同 `wait_port` 失败且改动为空；
  第 3 轮 duplicate adapter 后停止。

## 解释

环境注意：本次 VM 上的 `/home/vboxuser/ac15-rootfs` 在运行前已带有此前
profile 运行遗留的 `lib/libnvram_shim.so` 与 `dev/nvram`（本次命令没有
加载 support profile/hints，但 rootfs 不是干净的 profile-less 资产）。
因此这条结果只能证明当前 repair 在该 rootfs 状态下仍无法把 cfmd/socket
和 httpd 启动起来，不能当作完全干净的 strict 负证据；真正重测 AC15
strict 前需要一份未注入这些资产的干净 rootfs。

AC15 的既有 `ac15-httpd` **support profile**（本次盲测明确禁用了它）包含
`libnvram_shim.so`、`nvram` 资产以及“先启动 cfmd”的环境要求。当前 strict
pipeline 通过 staged facts/runtime probe 已经识别到 `cfmd` 依赖，但 repair
模型没有把可工作的 cfmd 启动/预加载步骤补进 adapter，最终端口未起。

这不是把 AC15 改回 profile-assisted 的理由，而是说明当前通用 runtime
intervention 仍缺一块：

- 目前 `runtime_env.start_cfmd` 只在动态阶段、且检测到 `preload` 时尝试；
- acceptance/repair 阶段没有把 cfmd 作为服务启动依赖通用地拉起；
- AC15 还可能需要 nvram shim/数据资产，单纯的进程启动不足以 profile-less
  复现，需要继续做通用依赖资产发现/注入，而不是按固件名加载 profile。

## 与正面跨固件证据的关系

- 同一当前代码在 DIR-825 上 strict profile-less **4/4**（Round 32 v14）；
- AC15 的失败说明“通用”尚未覆盖 cfmd/nvram 依赖型服务，是有价值的
  负证据；后续应优先补这个通用 runtime intervention，而不是继续调 AC20
  的单个 truth；
- 6 case 基线（Round 21：21/22）与 AC20 strict-blind v33（14/13）不变。

## 证据

- `docs/evidence/2026-12-29-ac15-strictblind-v1-negative/`
  - `result.json`、`pipeline.log`、`repair.json`
  - `staged.json`、`proposed-adapter.json`、`discovery.json`
