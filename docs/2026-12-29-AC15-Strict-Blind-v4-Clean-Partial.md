# Tenda AC15 strict profile-less v4（干净 rootfs）：启动接近成功但 wait_port 超时

日期：2026-12-29。

> Round 14 后续控制：直接用本页的最终修复 adapter 在干净副本上把 wait timeout
> 放到 30s 和 60s 仍失败；cfmd 反复 segv/reboot，30s 日志约 164MB，60s 后
> 无 port 80 listener。见 `docs/2026-12-29-AC15-Strict-Wait30-60-Control.md`。
> Round 16 进一步注入 Tenda NVRAM shim + 非空 NVRAM 数据 + `LD_PRELOAD`
> 后 accepted（runtime-assisted；shim only / empty nvram 仍失败）。见
> `docs/2026-12-30-AC15-NVRAM-Runtime-Assistance.md`。

## 修正机制：Windows staging 丢失可执行位和 soname

上一轮把 AC15 rootfs 在 Windows 上 tar 后上传，解包出的所有文件权限为
`-rw-rw-r--`，`bin/httpd`、`bin/cfmd` 实际不可执行；同时 `libz.so.1` 这个
soname/symlink 在 Windows 打包中丢失。qemu 因此报 rc=1 或
`can't load library 'libz.so.1'`，**不是 nvram shim 缺失**。

Round 39 重新从原始 tar 解包、恢复可执行位
（`find ... -type f -exec chmod a+rx {} +`）并补上
`lib/libz.so.1`（复制 `libz.so`）后重跑：

- `/bin/cfmd` 启动成功并产生 `/var/cfm_socket`；
- `/bin/httpd` 被成功拉取执行，日志出现：
  `webs: Listening for HTTP requests at address 192.168.0.1`；
- 仍无 support profile / runtime profile / auto hints；
- 原 clean v2 中“缺 nvram shim/seed 导致 cfmd rc1”的结论**作废**，那是
  Windows 可执行位/符号链接丢失和缺 libz 造成的 staging 假象。

## v4 剩余失败

adapter 的 `start_http_service` 中，cfmd start 与 wait_path 均成功，httpd
`start_process` 返回 ok；但随后

```text
wait_port {"port": 80, "host": "192.168.0.1"} -> port timed out
```

同时 cfmd 日志反复出现：

```text
**cfmd recv segv signals and reboot the system**
```

最终 `runtime_repair_failed` / `duplicate_adapter`，未到 dynamic。该结果
说明 AC15 在干净 rootfs 上已经可以加载 cfmd/httpd 并尝试监听，但仍有：

- cfmd 的 segv/reboot 稳定性问题；
- `wait_port` 时序/地址可达性（httpd 日志声明监听但探针超时）；
- 可能需要更长的启动等待或启动顺序/接口准备。

因此 AC15 仍**不计入 strict profile-less 成功**；但这是比“缺 nvram 资产”
更准确的新问题定位。

## 通用改进

与 AC15 无关的通用根因已修：

- `runtime_env.ensure_proc_mounts` 自动创建缺失的 `proc`/`sys` 目录；
- `new_firmware_pipeline` 每次远端 attempt 前用 sudo 清理 adapter/result，
  空写入快速失败；
- 内置 `httpd` 启动参数回退。

后续若要解决 AC15：应做通用的“服务已启动但端口探针未达”诊断（检查 cfmd
是否 segv、接口是否建立、适当延长 wait_port 超时、重试启动），并确保本地
staging 保留可执行位/symlink 后再上传，而不是加载 AC15 support profile。

## 证据

- `docs/evidence/2026-12-29-ac15-strictblind-v4-clean-partial/`
  - `result.json`、`pipeline.log`、`repair.json`
  - `staged.json`、`proposed-adapter.json`、`discovery.json`
