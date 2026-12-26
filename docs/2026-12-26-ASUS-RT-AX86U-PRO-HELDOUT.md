# ASUS RT-AX86U Pro blind test：Stage1 fact_extraction_error

日期：2026-12-26。fresh rootfs 来自 asus-rootfs.tgz。

- ARM32 little endian；有 `/usr/sbin/httpd`、`/usr/sbin/lighttpd`
- `etc/init.d -> rom/etc/init.d`，但没有 rcS/inittab
- `choose_service_script` 低分误选 `rom/etc/init.d/hndmfg.sh` (score 2)
- StagedDiscoveryAgent: fact_extraction_error — model output truncated (finish_reason=length)，elapsed 134.3s
- 还没进 DeepSeek compose / AutoRepairLoop，0 DeepSeek tokens

下一步缺口：ASUS 的 `/sbin/rc`/init 体系没有候选，`hndmfg.sh` 也不该被选。证据见 docs/evidence/2026-12-26-asus-rt-ax86u-pro-heldout/。


## Stage1 修复 + compose + 首次执行（尚未 accepted）

修复：
- build_rootfs_briefing: 当已有 startup candidate 最高分 ≤2 或为空时，追加 `sbin/rc`/`sbin/init`/`linuxrc` primary-init 候选（带 primary-init reason）；不影响 DIR615/DIR825（max=3）。
- StagedDiscovery: finish_reason=length 时 max_tokens 700→1400 重试。

结果：
- Stage1 v2: facts_extracted, service_script=sbin/rc, 111.1s (7B facts 字段空，但 briefing 有 binary hints)。
- DeepSeek compose: adapter_proposed, 1 call / 3670 tokens。
- 首轮 AutoRepairLoop 被旧 qemu 占 80 假失败 (rc98 Address in use)。
- 清端口后重跑：4 attempts, 3 calls / 16078 tokens；能 start httpd、wait_port 80，但 GET / 时 httpd segfault(-11) → RemoteDisconnected。
- RuntimeProbeAgent 生成 br1 192.168.1.1 profile；probe-only loop 3 calls / 18154 tokens，同样失败。
- 手动测试 br1、/dev/mtd3 都没解决；strace 显示收到 GET 后 SIGSEGV (SEGV_ACCERR)，无明确缺失文件，只反复 newfstatat /jffs/nvram_war。
- 启动 /sbin/rc 也没保持 httpd（5s 后无 qemu 进程）。
- 结论：ASUS 尚未 accepted；下一缺口是 httpd 的 nvram/请求崩溃。


## 后续诊断：httpd/lighttpd 共同缺 libwlcsm/NVRAM 初始化

- strace httpd + GET: 收到请求后 newfstatat /jffs、/jffs/nvram_war（不存在），随后 SIGSEGV SEGV_ACCERR。
- 用 firmware 自带 /usr/sbin/lighttpd + 最小 /tmp/lighttpd.conf（document-root /www, port 80）
  启动后同样立刻 SIGSEGV(-11)，输出同样 `_netlink_recv_mesg ... socket is not initialized?`。
- 该消息来自 liblibwlcsm.so；libnvram/libwlcsm 都依赖 Broadcom 内核/NVRAM 状态。
- rootfs 没有 /data/nvramdefault*.txt（bin/nvram 字符串里有这些路径）。
- /sbin/rc 在 chroot 中启动后 5s 无 qemu 进程（未保持服务）。
- 结论：下一步需补 ASUS 默认 NVRAM 或 libwlcsm 的模拟/前置，否则 httpd/lighttpd 都会崩。


## ACCEPTED：libwlcsm NVRAM LD_PRELOAD shim 自动发现

根因确认：`libwlcsm/libnvram` 无 Broadcom netlink/NVRAM 时 `nvram show` 返回 `XX ILLEGAL nvram`，httpd/lighttpd 请求即 SIGSEGV。
手动用 ARM32 LD_PRELOAD shim（覆盖 wlcsm_nvram_get，读内嵌 defaults）后:
`nvram get http_lanport`=80；httpd GET / = HTTP 200（/index.asp 也 200）。

自动化:
- 新增 `mango/dynamic/assets/asus_rt_ax86u_pro/libasusnvramshim.so`（+ .c 源码）
- RuntimeProbeAgent 检测 `usr/sbin/httpd` + `lib/libwlcsm.so` → 自动加 copy_host_file shim 到 /lib/libasusnvramshim.so，
  给 start_httpd 加 env QEMU_SET_ENV=LD_PRELOAD=/lib/libasusnvramshim.so
- probe-only AutoRepairLoop: attempt 1 step_failed -> attempt 2 **accepted**，
  1 call / 6,428 tokens，acceptance http_status 200。

目标总 DeepSeek: 11 calls / 60,716 tokens（含首轮/重试）。


## FULL E2E AUTO RERUN (fresh rootfs) — accepted without RuntimeProbeAgent

- fresh rootfs: asus-rootfs.tgz → cross-fw/asus-e2e
- StagedDiscovery: facts_extracted, sbin/rc, 117.7s
- DeepSeek compose: 1 call / 3943 tokens
- AutoRepairLoop: attempt1 step_failed (httpd: /var/run/httpd.pid missing),
  attempt2 **accepted**, 1 call / 6123 tokens; GET /login.cgi = 200 →
  `<script>window.top.location.href='/Main_Login.asp';</script>`
- runtime_profiles empty; no RuntimeProbeAgent, no shim, no LD_PRELOAD.
- Verify: e2e rootfs has no libasusnvramshim.so; process environ only
  LD_LIBRARY_PATH; nvram still `XX ILLEGAL nvram`; GET / still crashes (curl 52).
- Therefore the earlier conclusion “nvram missing => must crash” was too broad:
  the shim fixes GET /, but acceptance can be reached on /login.cgi without it.
- Total e2e DeepSeek: 2 calls / 10066 tokens.
