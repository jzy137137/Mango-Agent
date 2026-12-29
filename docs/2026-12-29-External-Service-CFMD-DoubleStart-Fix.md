# 外部服务复用 accepted adapter 时重复启动 cfmd 的修复

日期：2026-12-29。

> **口径说明**：下文 v2/v3 当时的动态阶段仍匹配了 `tenda-ac18-httpd` support
> profile（后续审计发现），因此 v3 的 7/32 不是有效 strict 结果；本文记录的
> cfmd 重复启动问题与修复本身仍然有效。有效 strict 重跑见
> `docs/2026-12-29-AC18-TrueStrict-v1.md`。

## 现象

Tenda AC18 strict 测试 v2 在第 5 个 report 后失败：

```text
[new-firmware] previous result crashed before formGetSysToolDDNS; restarting accepted adapter
[new-firmware] restart: executed
...
mango.dynamic.runtime_env.RuntimeEnvError:
    cfmd socket did not appear: /home/vboxuser/cross-fw/tenda-ac18-blind/rootfs/var/cfm_socket
```

host 结果为 `dynamic_remote_failed` / `remote_rc=1`，已完成 5 个 `dynamic.json`，但
36 个 report 的整轮 strict 验证被中断。

## 根因

`auto_loop.run_for_folder` 在检测到 rootfs 有 `bin/cfmd` 和 nvram shim 时，会无条件
`runtime_env.start_cfmd(...)`。但 `new_firmware_runner` 的实时服务路径已经把
`external_service=True`，并且 accepted adapter 的 `start_http_service` 已经启动
cfmd、等待 `/var/cfm_socket` 后才启动 httpd。

因此每个 report 都会：

1. 解链 adapter 已使用的 `/var/cfm_socket`；
2. 再启动一个新的 cfmd；
3. 在 20 秒内等不到新 socket 时抛错。

第一个 report 到几个 report 可能碰巧成功；一旦某个目标载荷使服务崩溃、runner
重启 accepted adapter，旧 cfmd 和新 cfmd 的 socket 竞争就会暴露，整轮中止。

## 修复

`mango/dynamic/auto_loop.py`：

- 仅当 `external_service=True` **且** requirement 声明的 `wait_socket` 已是 socket
  （`runtime_env._is_socket`）时，跳过 auto-loop 自己的 cfmd 启动；
- 记录 `environment.cfmd_skipped_external_service=true`，而不是写
  `cfmd_skipped_no_preload`；
- 如果外部服务没有提供 socket，仍保留原有回退：自行启动 cfmd。

这不是固件特判：任何 accepted adapter 自己启动 cfmd 的固件都适用。

## 验证

- 新增 2 个 `tests/test_auto_loop.py` 单测：
  - external service + 已有 cfmd socket → 不再启动第二个 cfmd；
  - external service + 无 socket → 仍会启动一个。
- 全量测试：`Ran 770 tests in 46.362s / OK (skipped=4)`（设置
  `MANGO_AC20_BINARY`；未设置时 skipped=5）。
- 修复后 AC18 strict v3 完整跑到 `dynamic_done`：
  **36 records / 7 positive**，无 Traceback / `RuntimeEnvError`。

## 仍未覆盖的清理问题

`new_firmware_runner._cleanup_repaired_service` 目前只杀监听目标端口的进程。
它在崩溃重启时会再启动 cfmd，但不主动清理上一代 cfmd。本轮结束后 VM 上仍有
10 个 `qemu-arm-static /bin/cfmd` 残留，已手工清理；这不改变 verdict，但后续
应补通用 rootfs 进程清理，否则反复测试会积累进程。

## 证据

- 失败轮：`docs/evidence/2026-12-29-ac18-strictblind-v1/v2-before-fix/`
  - `result.json`（`dynamic_remote_failed`）
  - `remote-dynamic.log`（cfmd socket 错误）
  - `pipeline.log`、`accepted-adapter.json`、`partial-reports.tar.gz`
- 成功轮：`docs/evidence/2026-12-29-ac18-strictblind-v1/`
  - `result.json`、`validate.json`、`truth.json`
  - `pipeline.log`、`full-test.log`
- 代码与单测：`mango/dynamic/auto_loop.py`、
  `tests/test_auto_loop.py`
