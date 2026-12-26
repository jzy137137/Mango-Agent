# DIR-615 C2 Hybrid Discovery held-out（失败）

日期：2026-12-26。目标：D-Link DIR-615 C2 3.03RUB21beta06（MIPS），
干净 rootfs = `dir615-heldout/rootfs`（从 `dir615-rootfs.tar.gz` 解出）。
httpd SHA256 = `2bc18062ab4555d2523c66f32237eed302655a6ebb7273051bf992e3065ec519`。

## 结果

1. `StagedDiscoveryAgent` → `status=no_service_script`
   - `init_scripts=[]`, `init_dirs=[]`（该固件没有 `etc/init.d`）
2. `DiscoveryAgent` free loop（本地 Qwen2.5-7B）14轮 / 364.1s → `budget_exhausted`，0 adapter
   - 模型读了 `etc/rc.d/rc.network` / `etc/ath/apcfg` / `etc/passwd` 等；
   - 它没有找到 `/etc/rc.d/rcS` -> `/sbin/rc` 二进制里的 `httpd &`，也未读 `sbin/httpd`；
   - 后来在 `read_text etc/rc.d/rc.network` 上重复调用。
3. 因 facts 阶段失败，没有进入 DeepSeek composer / AdapterExecutor 验收。

## 已确认的事实（供下一步修）

- `/etc/rc.d/rcS` 只有 mount、`rc init &`；`/sbin/rc` 的 strings 含 `httpd &` / `/var/run/httpd.pid`；
- 二进制 `sbin/httpd` 存在，`etc/rc.d` 没有 etc/init.d 结构；
- 通用 `search_text("httpd", glob="**/*")` 能命中 `sbin/rc`/`sbin/timer` 等二进制字符串；
- 结论：**held-out 未通过**，通用层需要支持非 `etc/init.d` 的启动机制（rc.d/rcS/binary strings）。

证据：`docs/evidence/2026-12-26-dir615-heldout/`。


## 补充：rc.d / rcS / inittab + 二进制 strings 已补

- `DiscoveryWorkspace.search_strings(pattern, glob='**/*')`：对可打印 runs 做 `strings` 式搜索
- `build_rootfs_briefing` 新增 rc_scripts / inittab_lines / binary_http_hints（20条）
- `choose_service_script` 在没有 init.d 时 fallback 到 rcS
- DIR-615:
  - briefing: rc_scripts=[rc.bridge,rc.network,rc.wlan,rcS], inittab 含 `::sysinit:/etc/rc.d/rcS`
  - binary_http_hints 找到 `sbin/rc -> "httpd &"` 和 `/sbin/httpd`
  - StagedDiscoveryAgent 现在 `status=facts_extracted`，service_script=etc/rc.d/rcS，23.0s
  - 但 7B facts 里 service_entrypoints 只有 rcS/telnetd，没利用 httpd& 线索
- AdapterComposer payload 加入 rc_scripts/inittab_lines/binary_http_hints
  - DeepSeek compose 成功（1956 tokens），生成 `httpd_bootstrap_auth_adapter`，确实引用了
    `sbin/rc` 的 `httpd &`
  - 但用了我 executor 不支持的 kinds：ensure_dir/exec/file_exists，以及非 literal evidence，warnings 10
  - 还未被 AdapterExecutor 执行/验收
- **剩余 gaps**：composer 的通用 prompt 没列 executor 支持 kinds；AdapterExecutor 仍硬编码
  qemu-arm-static，DIR-615 是 MIPS（需要 qemu-mips-static）


## 补充（goal round 1）：qemu 泛化 + allowed step kinds → DIR-615 HTTP 服务启动

- 添加 ELF e_machine 检测 → `elf_arch_hints` 对 DIR-615 得到 `MIPS-32-big-endian`
- `AdapterExecutor._qemu_args` 自动扫描 rootfs `qemu-*-static`，不再写死 qemu-arm
- AdapterComposer prompt 明确 allowed step kinds、chroot_exec 自动 prepend qemu（argv 不要含 qemu）、
  long-running 用 start_process；并带 elf_arch_hints
- DeepSeek 新草案3: 5 actions（prepare_runtime_dirs / start_httpd(copy_host_file qemu-mips + start_process /sbin/httpd)
  / wait_httpd_port / satisfy_admin_auth_dependency / authenticated_http_request）
- 实际执行第1次：`mkdir /var/run` 报 NotADirectoryError——DIR-615 `/var` 是 0 字节占位文件；
  加通用 `mkdir`修复（0-byte ancestor -> unlink 再建目录），第2次执行：
  - `status=executed`，无失败、无 rollback
  - HTTP GET / → 200，body 是 D-Link LOGIN 页面
  - **但 auth="admin" 只是无效 header；HTTP 200 只是登录页，不是认证成功**
  - 所以 held-out 已到“HTTP 服务启动并可访问”，尚未“authenticated acceptance”
- 线上调用：2次 compose（2053 + 2052 tokens，after prompt fix本轮的草案3）


## 第2轮：DIR-615 authenticated acceptance 成功

- 在第1轮 HTTP 200 登录页之后，读取 login.asp JS：字段 login_name/login_n/base64(admin)、login_pass/log_pass/base64("")。
- 首次 POST /login.cgi 后 httpd 崩（qemu signal 11）；查原因需要 `var/etc/nvram.conf`：
  - 创建 `var/run,var/tmp,tmp,var/log,var/etc,var/misc`
  - 复制 `etc/nvram.default` → `var/etc/nvram.conf` chmod 0666
- 重跑 adapter（httpd 启动）+ POST login.cgi：
  - HTTP 200，body `<script>document.location.href = 'index.asp'</script>` → has_index.asp
  - 随后 GET /index.asp → 200，4794B，包含 Internet Connection Setup Wizard，不是登录页
- **DIR-615 held-out：authenticated acceptance 成功**。
- 注意：nvram 准备、登录字段来自 `login.asp` 分析 + 之前 DIR-615 runtime 知识，**不是 DeepSeek 从头合成**；
  所以它验证的是跨固件探索 pipeline 能到达该目标，而“全自动无提示”的通用性还有保留。
