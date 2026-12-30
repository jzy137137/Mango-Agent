# AC15：NVRAM shim 运行时注入与最小条件（Round 16）

日期：2026-12-30。Round 14 已证明把 `wait_port` 放宽到 30s/60s 不够；
本轮定位到 cfmd 崩溃来自缺失的 NVRAM 运行时，并验证最小必需的注入条件。

> 后续更新（Round 17）：已把该注入接入 `AutoRepairLoop` 的确定性 runtime
> asset 路径；真实 AC15 v4 adapter 第一轮失败后自动注入、第二轮 accepted，
> 未调用 LLM。见 `docs/2026-12-30-AC15-Runtime-Asset-Intervention.md`。
> Round 18 已用该 adapter 在 32 个 reports 上运行 runtime-assisted dynamic：
> 32 records / 8 positive，140/140 请求身份收据 verified。见
> `docs/2026-12-30-AC15-Runtime-Assisted-Dynamic.md`。

## 结论先行

- 只注入 `libnvram_shim.so` + `LD_PRELOAD`，**不够**；
- 只注入 shim + 空 `/dev/nvram`，**不够**；
- 注入 shim + 非空的 host NVRAM 数据（142,027 字节）+ `LD_PRELOAD`，
  AC15 adapter 在 **1.96 秒内 accepted**；
- 因此这是**runtime-assisted** 成功，不是 strict profile-less 结果；
  它证明的是 AC15 的 cfmd 运行依赖，而不是通用固件能力已经不需要资产。

## 注入内容

使用 v4 最终 adapter（`tenda_http_bootstrap_auth`），只增加运行时注入：

1. `copy_host_file`：
   - 源 `data/service-profiles/ac15-httpd.assets/libnvram_shim.so`
   - 目标 `/lib/libnvram_shim.so`
   - SHA256 `e31684c8396365a801d3239de5e8d3bbbca7b725b59f35dd7c0f6e19a3b79067`
2. `copy_host_file`：
   - 源 `data/service-profiles/ac15-httpd.assets/nvram`
   - 目标 `/dev/nvram`
   - SHA256 `010fb7057dd14b0afc1f7d3b8bb484e1722cbb3de9b7b8b289e262e0d27bc13e`
3. 给 `/bin/cfmd` 与 `/bin/httpd` 的 `start_process` 加：
   - `QEMU_SET_ENV=LD_PRELOAD=/lib/libnvram_shim.so`

其余 adapter 步骤不变。

## 三个对照

| 变体 | `/dev/nvram` | adapter | 结果 |
|---|---|---|---|
| `shim_nvram` | 拷贝 host NVRAM 数据 | accepted（1.96s） | 1 个 port 80 listener，service identity verified |
| `shim_empty` | 创建空文件 | step_failed（21.33s） | cfmd 继续 segv，0 listener |
| `shim_only` | 不创建 | step_failed（26.44s） | cfmd 继续 segv，0 listener |

`shim_nvram` 日志：

```text
[nvshim] loaded
Could not open mtd device 2
[nvshim] pthread_create faked
...
webs: Listening for HTTP requests at address 192.168.0.1
```

`Could not open mtd device 2` 出现但不致命。`shim_empty` 和 `shim_only` 的结果
说明 cfmd 需要实际 NVRAM 数据，而不只是 shim 符号或一个空设备文件。

`shim_nvram` 服务身份：

- listener：`/bin/httpd`
- `binary_sha256=e9d1b92527c57f24d141fa10a7377237de66a9c4f9c1b83223adfa8f1f1db11d`
- `verified=true`，matched 1。

## 口径

这是 **runtime-assisted**，不能写成 strict profile-less：

- 使用了 Tenda NVRAM 专用 shim 和非空 NVRAM 数据资产；
- 资产来自 `data/service-profiles/ac15-httpd.assets`；
- 没有通过当前 `new_firmware_pipeline` 的自动 discovery + repair 重新产生
  accepted 状态，只验证了 v4 最终 adapter 加注入后的直接接受结果；
- 尚未进入 dynamic verdict，也没有新的 recall/precision 结果。

严格的意义：本轮证明了 AC15 的真实阻塞点是 NVRAM 运行时不完整，而不是
`wait_port` 超时；并把“只需要 shim”与“还需要 NVRAM 数据”区分开来。

## 与现有代码的关系

现有 `runtime_probe_agent` 已能在发现 cfmd 且提供 `MANGO_PROBE_ASSET_ROOTS`
时生成 shim / `/dev/nvram` / `LD_PRELOAD` 相关步骤，但需要：

- 配置可审计的 asset roots（当前 `data/service-profiles/ac15-httpd.assets` 下的
  文件名为 `nvram`，而 probe 搜索名是 `nvram-clean.bin`，需要显式适配或重命名
  一个证据资产）；
- 让自动 repair 采纳 `copy_host_file`、shim/NVRAM 资产和 `LD_PRELOAD`
  start_process 环境；现有 `probe_adoption_gaps` 只把部分结构步骤视为关键，
  并不强制 `copy_host_file` 或 start_process 的 env 差异。

这意味着下一轮可以把“runtime asset roots + 确定性的 runtime-probe 合并”
接进 `AutoRepairLoop`，但必须把结果标为 runtime-assisted，并在 blind 模式禁用。

## 测试与清理

- 本轮没有改产品代码。
- 全量测试仍是 Round 13 的 `Ran 859 tests / OK (skipped=8)`；VM 定向
  `162 tests / OK`。
- VM 的三个 rootfs 副本、qemu/cfmd 进程、mount、端口 80 和临时脚本均已清理；
  仅保留 `/home/vboxuser/ac15-shim-assets`（shim 与 NVRAM 数据）用于后续复现。
- 6 case 本轮未重跑；Round 12 的实测仍为 **21/22**。

## 证据

- `docs/evidence/2026-12-30-ac15-nvram-runtime/ac15-r16-shim_nvram-summary.json`
- `docs/evidence/2026-12-30-ac15-nvram-runtime/ac15-r16-shim_empty-summary.json`
- `docs/evidence/2026-12-30-ac15-nvram-runtime/ac15-r16-shim_only-summary.json`
- `docs/evidence/2026-12-30-ac15-nvram-runtime/ac15-r16-shim_nvram-adapter.json`
- `docs/evidence/2026-12-30-ac15-nvram-runtime/ac15_nvram_runtime_test.py`
