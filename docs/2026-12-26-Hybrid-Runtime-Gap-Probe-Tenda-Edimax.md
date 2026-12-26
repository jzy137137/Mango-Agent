# Tenda/Edimax 剩余运行态卡点 probe（2026-12-26）

补上 `copy_tree{src,dst}` 后做的手动可行性 probe（不花 DeepSeek）：

- **Edimax BR-6478AC V2**
  - `/bin/webs`（Boa 0.94）可启动并监听 port 80。
  - 日志：`Read hw setting header failed!, Offset=0` / `Initialize AP MIB failed!`；
    GET `/index.asp` 后 Boa SIGSEGV；因此拷贝 etc.tmp→etc 还不够。
  - busybox httpd 路线：`-h /` 返回 403；`/web/index.asp` 存在，`-h /web` 可能改善，
    但实际 UI web server 是 `/bin/webs`。
- **Tenda AC18**
  - 加 `copy_tree etc_ro→etc`、`webroot_ro→webroot` 仍 wait_port 80 超时。
  - 加 `ensure_dummy_interface br0 192.168.0.1/24` 后日志变为 `connect cfm failed!`。
  - 在 httpd 前启动 `/bin/cfmd` 后 cfmd `recv segv signals and reboot the system` 循环。
  - 说明 Tenda 需要 cfmd/nvram 运行态（此前动态环境用了 nvram shim）。
- 结论：入口发现已补齐并验证；下一层是目标运行态 harness，不是入口问题。

`copy_tree` 已加入 AdapterExecutor SUPPORTED/preflight/安全 mutating 检查与 composer prompt。
