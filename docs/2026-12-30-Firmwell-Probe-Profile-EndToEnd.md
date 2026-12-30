# Firmwell probe profile 端到端执行：依赖 symlink、qemu 启动与 HTTP 200

日期：2026-12-30。Round 39 验证了 `runtime_probe_agent` 会在 profile 中主动
生成 ELF 依赖 symlink 步骤，但当时只检查了 profile 内容，没有把 profile
步骤真正执行。本轮用 `AdapterExecutor` 直接执行生成的 `probe_steps`，验证
从依赖审计到真实 HTTP 响应的端到端路径。

## 1. 受控环境

- 基础 rootfs：`/home/vboxuser/dir615r-work/rootfs` 的临时副本（DIR-615
  case 使用的 rootfs，非全新原始镜像，可能带有此前 case 运行留下的运行时
  修改）；
- 受控变更：把 `/lib/libnvram.so` 移到 `/opt/lib/libnvram.so`，模拟 loader
  默认搜索路径之外的内部重定位库；
- rootfs 已带 `qemu-mips-static`；
- 未传入 support profile；直接使用 probe profile 的 `probe_steps` 执行；
- 该实验没有调用 LLM、没有重新 discovery adapter。

## 2. Probe profile

真实 `runtime_probe_agent --rootfs <copy>` 输出：

```text
status = profile_proposed
probe_steps = 5

0. ensure_dummy_interface {"name": "br0", "cidr": "192.168.0.50/24"}
1. symlink /lib/libnvram.so -> /opt/lib/libnvram.so
2. start_process /sbin/httpd
3. wait_port host=192.168.0.50 port=80
4. http_request GET / host=192.168.0.50 port=80
```

evidence：

```text
LAN address evidence: 192.168.0.50
ELF dependency audit: 10 nodes, 1 missing, 1 internal symlink replay steps
```

## 3. AdapterExecutor 真实执行

把上述 `probe_steps` 作为单个 action 交给真实 `AdapterExecutor`（qemu-user
+ chroot）执行：

```text
result status = executed
elapsed = 0.5s
failed_action = null

0 ensure_dummy_interface  ok=true
1 symlink                 ok=true
2 start_process           ok=true  pid=...
3 wait_port               ok=true
4 http_request            ok=true  HTTP 200

HTTP body length = 6131
HTTP title = "D-LINK CORPORATION, INC | WIRELESS ROUTER | LOGIN"
login form = present (login.cgi)
```

这证明 probe profile 中的内部 symlink replay 不只是文本步骤：它被真实
`AdapterExecutor` 执行，`/sbin/httpd` 经 qemu-mips 启动并监听，HTTP GET
实际返回 DIR-615 登录页面。

## 4. 测试

- 本轮没有修改生产代码，测试基线保持 Round 39 的 **908 tests**；
- Windows 全量：`Ran 908 tests / OK (skipped=8)`；
- VM 全量：`Ran 908 tests / OK (skipped=2)`；
- 日志见 Round 39：
  `docs/evidence/2026-12-30-ten-hour-sprint/windows-full-tests-round39.log`、
  `.../vm-full-tests-round39.log`。

## 5. 口径与限制

- **不是正式 acceptance**：直接执行 probe profile，没有 `acceptance` 断言、
  authenticated request、service identity gate/record 或 adapter 语义验收；
- **不是 strict profile-less 验收**：rootfs 是既有 DIR-615 case rootfs 副本，
  可能带有此前运行时修改；该实验验证的是依赖审计与 probe 步骤执行链路；
- `HTTP 200` 只是登录页响应，不代表认证、漏洞确认或 truth/precision；
- 仍没有真实 LLM repair loop 的天然缺库端到端案例；受控移库不是固件天然
  缺陷；
- 仍不覆盖 `LD_LIBRARY_PATH`、`ld.so.cache`、`LD_PRELOAD`、dlopen 插件和
  完整符号版本/ABI 校验。

## 6. 证据

- `docs/evidence/2026-12-30-firmwell-probe-exec/probe-profile.json`
- `docs/evidence/2026-12-30-firmwell-probe-exec/executor-result.json`
- `docs/evidence/2026-12-30-firmwell-probe-exec/executor-summary.json`
- `docs/evidence/2026-12-30-firmwell-probe-exec/probe-run.log`
- `docs/evidence/2026-12-30-firmwell-probe-exec/execute_probe_profile.py`
- `docs/evidence/2026-12-30-firmwell-probe-exec/run_probe_profile_exec.sh`
