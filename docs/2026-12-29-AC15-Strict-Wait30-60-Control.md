# AC15 strict：30s / 60s wait_port 控制组

日期：2026-12-29（Round 14）。

> 后续更新（Round 16）：根因已定位为 NVRAM 运行时数据缺失。注入 Tenda
> `libnvram_shim.so`、非空 NVRAM 数据并设置 `LD_PRELOAD` 后，AC15 在 1.96s
> accepted；这是 runtime-assisted，不是 strict profile-less。见
> `docs/2026-12-30-AC15-NVRAM-Runtime-Assistance.md`。

## 目的

AC15 strict v4 失败在 `wait_port`（默认 10s）。当前远端 pipeline 的
adapter attempt 已把默认 timeout 放宽到 30s，但当时没有在 AC15 上复测。
本轮直接用 v4 的最终修复 adapter 在干净 rootfs 副本上分别跑 30s 和 60s，
判断超时放宽是否足以 accepted；不调用 LLM，也不修改源 rootfs。

## 方法

- adapter：`docs/evidence/2026-12-29-ac15-strictblind-v4-clean-partial/repair.json`
  中的最终 `adapter`（5 个 action，`tenda_http_bootstrap_auth`）；
- rootfs：`/home/vboxuser/ac15-rootfs-clean-round39` 的独立 rsync 副本；
- `AdapterExecutor(timeout=30.0 / 60.0, http_host=192.168.0.1, http_port=80)`；
- 直接执行 adapter，不经过 LLM repair；
- 结束后终止 child、释放 proc/sys mount、删除 rootfs 副本。

## 结果

### 30 秒

```text
preflight_warnings = []
adapter_status = step_failed
失败步骤 = start_http_service / wait_port
```

前面的步骤都成功：

- dirs / copy_tree / install qemu-arm-static；
- `start_process /bin/cfmd`；
- `wait_path /var/cfm_socket`；
- `start_process /bin/httpd`。

httpd 日志最终出现：

```text
connect: Connection refused
...
webs: Listening for HTTP requests at address 192.168.0.1
```

但 adapter 仍返回 `wait_port` 失败。cfmd 的 30 秒输出约 164MB，内容反复是：

```text
cfmd recv segv signals and reboot the system
```

### 60 秒

```text
preflight_warnings = []
adapter_status = step_failed
失败步骤 = start_http_service / wait_port
elapsed_s = 61.41
```

在前面同样步骤成功后，等待 60s 仍失败。失败后立即扫描：

```text
process_count = 2
listener_count = 0
port 80 listeners = []
```

httpd 日志为空；cfmd 仍是连续的 `cfmd recv segv signals and reboot the
system`。60s 运行结束后脚本已杀掉进程、卸载 mount 并删除副本，端口 80
无残留 listener。

## 结论

- **仅把 wait_port 从 10s 放宽到 30s 或 60s 不能解决 AC15**；
- 当前阻塞更可能来自 cfmd 的反复 segv/reboot 不稳定，而不是单纯启动慢；
- AC15 仍未进入 accepted，因此没有新的 strict accepted/dynamic verdict；
- 本轮没有新增代码；全量测试仍是 `Ran 859 tests / OK (skipped=8)`，
  VM 定向 `162 tests / OK`。
- 下一步要解决的是 AC15 的 cfmd 设备/NVRAM/runtime 依赖或进入 device/kernel
  tier B，而不是继续加大 wait timeout。

## 证据

- `docs/evidence/2026-12-29-ac15-wait30-control/ac15-wait30-summary.json`
- `docs/evidence/2026-12-29-ac15-wait30-control/ac15-httpd.log`
- `docs/evidence/2026-12-29-ac15-wait30-control/ac15-cfmd-tail.log`
- `docs/evidence/2026-12-29-ac15-wait30-control/ac15_wait30_test.py`
- `docs/evidence/2026-12-29-ac15-wait30-control/adapter.json`
- `docs/evidence/2026-12-29-ac15-wait60-control/summary.json`
- `docs/evidence/2026-12-29-ac15-wait60-control/ac15_wait60_test.py`
- `docs/evidence/2026-12-29-ac15-wait60-control/adapter.json`

完整 cfmd 日志（30s 约 164MB）没有提交；只保留末尾片段和 summary，运行副本已
删除。
