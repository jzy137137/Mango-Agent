# AC20 profile-less blind：recall 恢复到 7/11（2026-12-28）

## 结果

输入：host rootfs `D:/chatgpt/ac20-reference/squashfs-root`（clean 提取）；VM 新 clean 副本
`/home/vboxuser/ac20-rootfs-clean-20261228b`（D tar 重传 + 旧 rootfs 的 symlink/dev）。
flags：`--no-support-profile --no-runtime-profiles --no-auto-hints`。

- **stage dynamic_done, 11 records / 7 positive / 121.2s**
- metadata：`support_profile_used=false, runtime_profiles_used=0,
  profile_assisted=false, auto_hints_used=false, hints=0`
- repair：attempt1/2 step_failed → attempt3 accepted（43.4s）
- host 自动推导：192.168.0.1
- 7 个 positive（全部 dynamic_crash）：
  GetParentControlInfo, formSetPPTPUserList, setSmartPowerManagement,
  fromSetRouteStatic, fromSetSysTime, formSetFirewallCfg, fromSetWifiGusetBasic
- 无 truth 传入，不声明 recall/precision；truth 评测是离线事后做的。

## 关键修复

external service 模式下 qemu 是父进程、真正 httpd 是子进程。请求 1024B 后
httpd 子进程 SIGSEGV，但 qemu 父进程没有退出，`ServiceSession.proc.poll()`
看不到崩溃，于是把 `resp_len=0` 误判成 no-crash。

修复：三个 `new_firmware_runner` external 入口给 `auto_loop` 的 dynamic_kwargs
加 `"child_signal_monitor": True`。ServiceSession 用 strace 监视 listener 子进程
的 SIGSEGV/SIGBUS/SIGABRT/SIGILL/SIGFPE。

v6 C0001 `dynamic.json` 证据：
- measurements: one_shot=False, external_service=True, child_signal_monitor=True
- chain0: 64/200/512 no-crash，1024B → `status=crash, signal=SIGSEGV,
  child_crash=true, resp_len=0`
- chain1: dynamic_crash
- 两条链 verdict 均 dynamic_crash

## truth 口径（离线）

`data/truth-ac20.json` 中这 11 个 tested function：
- v6 严格 dynamic_crash：**7/11 = 63.6%**
- 旧 baseline 严格 crash 口径：7/11；旧 status-positive 口径 9/11 含 2 个 no_crash，不能混用
- 在旧 crash-positive 的 7 个函数上：旧 7/7，profile-less v6 7/7 = 100%
- precision：缺少完整负例 truth，不能计算

## 验证

- targeted tests: test_new_firmware_runner / test_new_firmware_pipeline 16 pass
- 全量：659 passed / 4 skipped（见 runs/unittest-after-ac20-v6-child-monitor-full.txt）
- 证据目录：docs/evidence/2026-12-28-ac20-strictblind-clean-v6/
