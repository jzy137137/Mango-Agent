# case runner 的 DIR-816L readiness 与 coverage 残留进程修复

日期：2026-12-28（Round 6）。这两个问题不是动态 verdict 逻辑错误，而是测试环境
生命周期问题；不修会让 6 case 回归被相邻 case 污染。

## 1. DIR-816L：boot 进程生命周期与 UPNP readiness

### 现象

- 早期 `_boot_dir816l` 只等 90s，VM 冷启动慢时会误判 boot 失败。
- `dir816l_rcs_boot.sh` 里的 `timeout 150 chroot .../rcS` 会在 150s 杀掉
  httpd 的父进程；后续动态请求变成 `no-listener`。
- boot 脚本失败时，case_runner 的 `finally` 没有进入，残留 rcS 之后又把端口拉起，
  继续跑的下一个 case 可能被打到；这曾污染 Edimax 轮次。
- 即使 TCP 80/49152 已打开，UPnP/SSDP 的 UDP 1900 和 handler 仍会稍后才工作。

### 修复

- `_boot_dir816l` 等待窗口 90s → 360s；boot 脚本 `timeout` 150s → 1800s。
- 启动条件改为：TCP 80 + TCP 49152 + **UDP 1900 监听**，之后再 settle **60s**。
- 成功和失败路径都清理 boot 进程组，并清掉所有 big-endian `mips-binfmt-P`
  进程。
- boot 脚本在 case_runner 里会先把 CRLF 转 LF；直接执行脚本时需同样处理。

### 迭代证据（同一台 VM、无 mtdram）

| 版本 | 启动等待策略 | 结果 | 漏报 |
|---|---|---:|---|
| round6d | TCP 就绪 + settle 20s | 2/6 | genacgi_main、soapcgi_main、ssdpcgi_main、sub_40F700 |
| round6e | TCP + UDP 1900 就绪 + settle 10s | 3/6 | genacgi_main、ssdpcgi_main、sub_40F700 |
| round6f | TCP + UDP 1900 就绪 + settle 60s | **5/6** | 仅 sub_40F700 |

无 mtdram 的受控 manual boot 也验证过：UDP 1900 就绪后发送 M-SEARCH 会创建
`/var/run/ssdp_pwn2` marker。`/dev/mtdblock/1`、`/2` 的 "Unable to open device"
日志在可成功的环境里仍会出现，**不是** UPnP 的直接阻塞点；不要用 mtdram 作为
6 case 的隐藏前提。

### 测试

- `test_dir816l_boot_timeout_cleans_up_process_group`
- `test_dir816l_cleanup_kills_boot_group_and_mips_processes`
- `test_dir816l_boot_failure_enters_runner_cleanup`
- `test_dir816l_waits_for_upnp_udp_listener`
- `test_udp_port_listener_parser`

## 2. Edimax → M32：coverage 子进程残留污染

### 现象

Round 6 中 Edimax 6/6 后 M32 变成 0/2，M32 的 HTTP 响应是 Boa 400。检查发现
Edimax 的 coverage 运行留下了：

```text
/.mango_qemu -d exec,nochain ... /bin/webs
```

它已 daemonize、ppid=1，仍监听 `0.0.0.0:80`。M32Harness 只等 `127.0.0.1:80`
可连接就认为自己的 httpd 已监听，于是把请求发到了 Edimax 的 Boa。

### 修复

`dynamic_coverage.collect_for_request` 的 `finally` 在 `_kill(proc)` 之外再调用
`dynamic_runner._kill_guest(runtime.get("guest_bin"))`，杀掉 daemonize 后
reparent 的 guest 进程。

### 验证

- 修复前：Edimax 6/6 → M32 0/2；VM 上残留 webs 进程。
- 修复后 round6g：Edimax 6/6 → M32 2/2；结束后无 80 监听、无 `webs` 进程。

### 测试

- `test_collect_for_request_kills_daemonized_guest`

## 3. 证据与验证

- DIR-816L 中间轮日志：
  - `docs/evidence/2026-12-28-case-runner-fix/dir816l-206-round6d-settle20.log`
  - `docs/evidence/2026-12-28-case-runner-fix/dir816l-206-round6e-udp10s.log`
- 最终 6 case 结果与日志：
  - `docs/evidence/2026-12-28-six-case-regression-round6/`
- 全量单测：**678 passed / 4 skipped**
  （`runs/unittest-round6-final-full.txt`）
