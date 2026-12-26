# ASUS RT-AC68U 3.0.0.4.386.52102 blind test：accepted

日期：2026-12-26。ARM32/uClibc，httpd sha 3bb17db1...；clean rootfs 来自 asus_rootfs.sqfs。

- Stage1: facts_extracted, sbin/rc, 106.0s
- compose: 首次 output truncated(1200)；提高 max_tokens 3000 重试后 adapter_proposed；
  合计 2 calls / 7,515 tokens。
- 初始 AutoRepairLoop: 4 rounds，3 calls/16,662；3次 preflight(qemu-arm-static 相对路径) +
  step_failed bootstrap_nvram_admin_defaults（nvram commit 无 /dev/nvram segfault）。
- RuntimeProbeAgent 自动 hint (hash 3bb17d...): /var/run, var/etc/nvram.conf,
  /dev/nvram empty, cert/key assets; wait_port timeout 40；http path /login.cgi。
  同时修 wait_port 忽略 args.timeout 的 bug（原来硬编码 self.timeout=10）。
- probe-only AutoRepairLoop: 4 rounds → accepted，3 calls/20,315 tokens；
  final GET /login.cgi = HTTP 200 httpd/2.0 → /Main_Login.asp。

总计 DeepSeek: 8 calls / 44,492 tokens。全量测试 516 passed / 4 skipped（本次修改）。

关键: httpd 启动需要 ~20s；没有 /var/run → 写 pid 失败；没有 cert/key → 生成证书失败；
没有 /dev/nvram → 空读后请求 SIGSEGV；/login.cgi 可 200，GET / 仍会崩。
