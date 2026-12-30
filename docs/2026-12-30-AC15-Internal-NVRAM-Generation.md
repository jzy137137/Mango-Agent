# FirmCure 内部 NVRAM 生成：rootfs 默认 + 三个 MAC 占位（Round 35）

日期：2026-12-30。Round 32 曾得到负向结果：只从 AC15 rootfs 的
`webroot_ro/nvram_default.cfg` + `webroot_ro/default.cfg` 生成 NVRAM 时，
cfmd 反复 segv、httpd 的 `wait_port 80` 超时，因此当时仍依赖 host `nvram`。
本轮进一步做键级差异和真实变体实验，定位到根因只差三个 MAC 键，并完成了
内部 NVRAM 生成的产品化与真实 acceptance 验证。

## 1. 键级差异：负结果被修正

host NVRAM asset 是 NUL 分隔的 `key=value`，4,885 个唯一键；rootfs 默认
配置 union 为 1,797 个键（旧 Round 32 脚本排除了两个 `urlgroup.*` 键，
所以当时报 1,795）。host 有而默认配置没有的 4,096 个键分成：

```text
4090 个 vlan<N>ports
   3 个 MAC 键：et0macaddr, 0:macaddr, 1:macaddr
   3 个配置键：default_nvram, mes, redirect_flag
```

其中 4,089 个 `vlan<N>ports` 为空；非空的只有 `vlan1ports`（`1  2  3  4
5*`）和六个非 VLAN 键。根因实验（真实 qemu-user，rootfs 副本）：

### 第一轮：VLAN 占位不是充分条件

```text
变体                         keys   cfmd 3s 状态        httpd :80
host NVRAM 对照              4885   0 segv、稳定        监听
纯 rootfs 默认               1797   反复 segv           未验证
+ 全部 vlan 空占位           5892   反复 segv           未验证
+ vlan1ports 值              5892   反复 segv           未验证
+ vlan1 值 + 六个其他键      5898   0 segv、稳定        监听
```

第一轮 3 秒窗口内 `base_defaults` 的 cfmd log 出现 683,357 次
`segv signals`；`vlan_empty`/`vlan1_value` 分别约 150k/149k 次。

### 第二轮：MAC 键是必要条件且已足够

```text
变体                                      keys   cfmd 3s        httpd :80
base + 三个 MAC 键                       1800   0 segv、稳定    监听
base + 三个 MAC 键 + default_nvram       1801   0 segv、稳定    监听
base + default_nvram 单独                1798   反复 segv       未监听
base + mes 单独                          1798   反复 segv       未监听
base + redirect_flag 单独                1798   反复 segv       未监听
base + default_nvram/mes/redirect_flag   1800   反复 segv       未监听
base + 全部六个非 VLAN 键                1803   0 segv、稳定    监听
```

结论：在当前 AC15 rootfs 和真实 qemu-user 环境中，**补上
`et0macaddr=00:11:22:33:44:55`、`0:macaddr=00:11:22:33:44:56`、
`1:macaddr=00:11:22:33:44:57` 就足以让 cfmd 稳定并让 httpd 监听 80**；
4,090 个 VLAN 占位、`default_nvram`、`mes`、`redirect_flag` 都不是必需。
这些 MAC 是测试 harness 的确定性占位值，不是从 host NVRAM 资产复制，也不
冒充真实设备 MAC。

## 2. 产品实现

### 2.1 `mango/dynamic/nvram_defaults.py`

- 从 `webroot_ro/nvram_default.cfg` 和 `webroot_ro/default.cfg` 解析
  `key=value`；
- 不覆盖已有的 MAC 值；只对缺失或空的 `et0macaddr`、`0:macaddr`、
  `1:macaddr` 注入确定性占位：默认 `00:11:22:33:44:55`，后两个按
  `et0macaddr`（或 MAC base）+1/+2 派生；
- 输出 NUL 分隔 `key=value\0` 文本，返回 `keys`、`bytes`、
  `synthetic_keys`、`synthetic_defaults`、`sources_used`、`invalid_lines`、
  `sha256`；
- 没有默认配置时返回 `status=unavailable`，不伪造 NVRAM。

### 2.2 runtime probe 接入

`runtime_probe_agent.probe_runtime_profile` 在 rootfs 没有 `/dev/nvram`
时：

1. 优先调用 `nvram_defaults.generate_from_rootfs(root)`；
2. 生成成功时提出紧凑的确定性步骤
   `{"kind": "write_nvram_defaults", "args": {"path": "/dev/nvram"}}`，
   不再把 44KB 文本塞进 runtime profile；
3. 生成失败时才回退到原有 host `nvram`/`nvram-clean.bin` 资产复制；
4. 在 evidence/notes 中记录内部生成键数、来源和 synthetic MAC 键。

### 2.3 AdapterExecutor

- `SUPPORTED` 新增 `write_nvram_defaults`；
- 执行时调用同一个 `nvram_defaults.generate_from_rootfs(self.root)`，
  写 `/dev/nvram`，并在步骤结果中记录 `keys`/`sources_used`/
  `synthetic_keys`/`sha256`；
- 没有可用默认配置时抛出 `AdapterStepError`，不写空文件、不伪造成功。

### 2.4 真实 probe 结果

在真实 AC15 rootfs（clean round39 副本，带 `etc/init.d/rcS` service_script
上下文）运行 runtime probe：

```text
status = profile_proposed
profile_steps = 9
write_nvram_defaults /dev/nvram = 1
host_assets 中 /dev/nvram = 0
copy_host_file 到 /dev/nvram = 0
内部键数 = 1800
synthetic MAC 键 = et0macaddr, 0:macaddr, 1:macaddr
evidence = rootfs-generated NVRAM: 1800 keys from
           webroot_ro/nvram_default.cfg,webroot_ro/default.cfg;
           synthetic MAC placeholders: et0macaddr,0:macaddr,1:macaddr
```

这与单元测试一致：新 probe 路径不再需要 host NVRAM 数据资产。

## 3. 真实 acceptance / dynamic

### 3.1 C0179-a0 烟测

使用真实 AC15 accepted adapter（cache/复用，不是本轮 fresh discovery），
把 adapter 中的 host `/dev/nvram` 复制替换为
`write_text` 生成的内部 NVRAM，并把 shim 预置在 rootfs 以隔离 host shim
allowlist：

```text
adapter = accepted
stage = dynamic_done
status = dynamic_done
records = 1
initial positive = 0
elapsed = 83.6s
rootfs 默认键 = 1797
内部 NVRAM keys = 1800（+3 synthetic MAC）
host nvram copy = false
host shim copy = false
```

C0179-a0 的 formSetCfm 初始行本来就是 no-crash（它在 coverage/guard 阶段才
出现 crash），所以烟测的 0 initial positive 符合预期；关键结果是 adapter
accepted、认证 pre-requests 和动态请求在内部 NVRAM 下正常执行。

随后把同一烟测 adapter 改为直接使用产品步骤
`write_nvram_defaults /dev/nvram`（不再在 adapter 中携带生成的文本），再次
运行 C0179-a0：

```text
adapter = accepted
stage/status = dynamic_done/dynamic_done
records = 1
initial positive = 0
elapsed = 83.8s
nvram_step_kind = write_nvram_defaults
host nvram copy = false
host shim copy = false
```

这说明 `AdapterExecutor` 的确定性 NVRAM 步骤在真实 AC15 rootfs 上可执行，
并保持与 helper 生成的 `write_text` 路径相同的结果。

### 3.2 全量 32-report acceptance

同一内部 NVRAM 生成路径在完整验证集上再次运行（accepted adapter 仍复用，
support profile 关闭，coverage feedback 关闭，service identity 记录开启）：

```text
stage = dynamic_done
records = 32
positive_count = 12
dynamic verdicts = 36 no-crash、18 crash、0 unverified、0 confirmed
service restarts = 19（real crash 后重启均执行）
service identity = verified（期望 /bin/cfmd、/bin/httpd）
elapsed = 1540.6s
host nvram copy = false
host shim copy = false（shim 预置在 rootfs）
```

12 个 positive 函数与 Round 23 缓存 discovery/repair pipeline 回放结果**逐个
相同**：

```text
formSetSpeedWan, setSmartPowerManagement, GetParentControlInfo,
saveParentControlInfo, fromDhcpListClient, formSetPPTPUserList,
fromAdvSetLanip, formSetVirtualSer, fromSetRouteStatic, addWifiMacFilter,
formWifiWpsOOB, formExpandDlnaFile
```

即本轮用 rootfs 默认配置 + 三个合成 MAC 键替代 host `nvram` 数据后，AC15
完整 dynamic 的 record/positive/verdict 计数与既有结果一致；这是一次真实的
**内部 NVRAM 正确性对照**，不是新漏洞发现或 fresh discovery。

## 4. 测试

- 新增 6 个测试，基线 888 → **894**：
  - `test_nvram_defaults.py` 4 个：默认配置解析、无损保留已有 MAC、
    MAC base 派生、无默认配置 fail-closed；
  - runtime probe 1 个：内部生成优先于 host nvram fallback，且不产生
    host nvram copy；
  - AdapterExecutor 1 个：`write_nvram_defaults` 成功写入与无默认配置
    fail-closed；
- Windows 全量：`Ran 894 tests / OK (skipped=8)`；
- VM 全量：`Ran 894 tests / OK (skipped=2)`。

## 5. 口径与限制

- 仍为 **runtime-assisted**，不是 strict profile-less：AC15 仍使用 host
  `libnvram_shim.so` + `LD_PRELOAD`，qemu-user，且本验证复用此前 accepted
  adapter；本轮消除的是 host **NVRAM 数据**资产，不是 shim、qemu 或 discovery
  LLM 依赖；
- 三个 MAC 是确定性合成占位，不是从真实设备或 host nvram 复制；生成结果
  的 `synthetic_keys` 会持续审计；
- 生成 NVRAM 有 1,800 个键，与 host asset 的 4,885 键不相同：缺少 4,093 个
  host 键（4,090 个 VLAN 占位 + `default_nvram`/`mes`/`redirect_flag`），
  另有 1,008 个默认配置额外键；真实实验证明当前 cfmd/httpd 不需要这些 host
  键，但不能把该结论外推到其他固件；
- 没有 fresh LLM discovery/repair，没有新 truth、recall 或 precision 结论；
- 旧 Round 32 的负结果保留为历史证据，已被本轮更细的键级实验修正。

## 6. 证据

- NVRAM 键级变体：
  `docs/evidence/2026-12-30-internal-nvram-vlan/`
  - `first-build.log`、`first-probe.log`（第一轮，日志写入因 segv 过大失败）
  - `second-build.log`、`second-probe.log`、`second-probe-summary.json`
  - `build_nvram_variants.py`、`probe_nvram_variants.py`、
    `setup_nvram_variant_workspace.sh`
- 产品化与真实 acceptance：
  `docs/evidence/2026-12-30-internal-nvram-macs/`
  - `runtime-probe.json`、`runtime-probe.log`、`staged-min.json`
  - `smoke-summary.json`、`smoke-result.json`、`smoke-run.log`
  - `setup_acceptance_workspace.sh`、
    `test_internal_nvram_macs_acceptance.py`
- 测试日志：
  `docs/evidence/2026-12-30-ten-hour-sprint/windows-full-tests-round35.log`、
  `.../vm-full-tests-round35.log`
