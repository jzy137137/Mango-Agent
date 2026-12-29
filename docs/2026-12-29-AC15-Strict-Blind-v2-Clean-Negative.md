# Tenda AC15 strict profile-less v2（干净 rootfs）：有效负证据

日期：2026-12-29。

> **Round 39 更正**：本 v2 “缺 nvram shim/seed 导致 httpd/cfmd rc=1”的结论
> 无效。Windows staging 打包丢失了可执行位和 `libz.so.1` soname；恢复
> `chmod +x` 与 `lib/libz.so.1` 后，cfmd 能启动并产生 `/var/cfm_socket`，
> httpd 日志显示监听 192.168.0.1，但 `wait_port 80 @ 192.168.0.1` 仍超时，
> cfmd 日志反复出现 segv/reboot。见
> `docs/2026-12-29-AC15-Strict-Blind-v4-Clean-Partial.md`。

在释放 VM 磁盘并修复远端临时文件残留后，用一份**未注入 nvram shim/数据的
干净 AC15 rootfs** 重跑 strict profile-less：

```text
--no-support-profile --no-runtime-profiles --no-auto-hints
```

- 干净 rootfs：`/home/vboxuser/ac15-rootfs-clean-round36`（contains
  `bin/httpd`、`bin/cfmd`；没有 `lib/libnvram_shim.so`、没有 `dev/nvram`）
- reports：`/home/vboxuser/ac15-auto-batch-full/reports`（35 个）

## 结果

- **stage: `runtime_repair_failed`**
- status: `duplicate_adapter`，3 rounds；未到 dynamic，没有 records
- round 1：`/bin/httpd` 启动后立即 `returncode=1` / `daemonized=false`，
  `start_http_service` 失败；
- round 2：模型加入 `prepare_http_dependencies`，启动 `/bin/cfmd` 也立即
  `returncode=1` / `daemonized=false`；未产生 `/var/cfm_socket`；
- round 3：duplicate adapter 停止。

## 结论

这是一条**有效的干净 strict 负证据**：

- AC15 的 httpd 依赖 cfmd；在没有 nvram shim/seed 的干净 rootfs 中，cfmd
  无法初始化，httpd 也随之退出；
- 当前通用 pipeline 能识别 cfmd 依赖并让模型尝试启动，但还缺少通用地提供
  nvram shim/初始 nvram 数据或等价配置服务的 runtime intervention；
- 因此 AC15 仍不能算 profile-less 成功。下一步方向是**通用的 Tenda
  cfmd/nvram 依赖注入**（按架构/API 探测与生成，而不是按 AC15 固件名加载
  support profile），或用受控的配置服务 shim 验证 acceptance 语义。

此前的 v1 失败已由磁盘满和 rootfs 污染作废；本 v2 是干净重测。

## 与其它固件的关系

同一套当前代码已经在 DIR-825（4/4）、DIR-615（2/2）、M32（2/2）和 AC20
（14/13）strict profile-less 成功；AC15 是 cfmd/nvram 依赖型固件的独立
未完成方向。

## 证据

- `docs/evidence/2026-12-29-ac15-strictblind-v2-clean-negative/`
  - `result.json`、`pipeline.log`、`repair.json`
  - `staged.json`、`proposed-adapter.json`、`discovery.json`
