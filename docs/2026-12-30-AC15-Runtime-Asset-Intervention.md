# AC15：FirmCure 确定性 runtime asset 注入（Round 17）

日期：2026-12-30。Round 16 手工验证了 NVRAM shim + NVRAM 数据 +
`LD_PRELOAD` 能让 AC15 accepted；这一轮把它接入 `AutoRepairLoop` 的确定性
修复路径，并在真实 AC15 adapter 上端到端验证。

> 后续更新（Round 18）：用该 accepted adapter 对 32 个 AC15 static reports
> 跑了 runtime-assisted dynamic：32 records / 8 positive，140/140 请求身份
> 收据 verified；不是 strict benchmark。见
> `docs/2026-12-30-AC15-Runtime-Assisted-Dynamic.md`。

## 这轮改了什么

### 1. runtime-probe 接受现有 `nvram` 资产名

`runtime_probe_agent` 原来只搜索 `nvram-clean.bin`。现有可审计资产目录
`data/service-profiles/ac15-httpd.assets/nvram` 使用的是 `nvram` 名称，
因此增加回退查找：

```text
nvram-clean.bin -> 找不到时尝试 nvram
```

仍要求资产通过显式 `MANGO_PROBE_ASSET_ROOTS` / `asset_roots` 提供，未配置
资产根时不会凭空生成 host asset。

### 2. 确定性 runtime asset / env 合并

`repair_loop.py` 新增：

```text
apply_runtime_asset_steps(adapter, probe)
```

它只处理 runtime probe 明确提供的内容：

- `probe.host_assets` → 新增 `copy_host_file` 动作，放在主服务启动前；
- `probe.probe_steps` 中 `start_process` 的 `env` → 合并到 adapter 中相同
  argv 的现有 `start_process` 步骤；
- 目标路径已有复制步骤则跳过，避免重复；
- 不复制 `copy_tree`，不改写其它结构步骤；
- 没有 host asset copy 时，不抢占 LLM 的正常修复路径。

### 3. 接入 AutoRepairLoop

失败后仍照旧生成 runtime probe；在进入 LLM 修复前，如果：

1. probe 存在；
2. 本轮还没有尝试过 runtime asset 注入；
3. 还有下一轮 attempt；
4. `apply_runtime_asset_steps` 产生了 host asset copy；

就：

- 应用 host assets 和 env；
- 在 `repair_history` / `trace` 写 `runtime_asset_intervention`；
- 直接进入下一轮 attempt，不调用 LLM；
- 同一轮修复流程中最多自动尝试一次。

## 真实 AC15 端到端验证

输入：

- rootfs：`/home/vboxuser/ac15-rootfs-clean-round39` 的独立副本；
- adapter：AC15 v4 最终 adapter（`tenda_http_bootstrap_auth`）；
- asset roots：`/home/vboxuser/ac15-shim-assets`；
- `chat`：如果被调用就抛 `AssertionError`，用于证明确定性路径没有调用模型。

结果：

```text
round 1: step_failed  wait_port / port timed out
runtime_probe: waiting_port, step_count=10
runtime_asset_intervention.applied = 4
  - copy /lib/libnvram_shim.so
  - copy /dev/nvram
  - LD_PRELOAD on /bin/cfmd
  - LD_PRELOAD on /bin/httpd
round 2: accepted
loop_status = accepted
rounds = 2
elapsed_s = 25.6
llm_called = false
```

服务身份：

```text
listener = /bin/httpd
binary_sha256 = e9d1b92527c57f24d141fa10a7377237de66a9c4f9c1b83223adfa8f1f1db11d
verified = true
matched_count = 1
```

`accepted_has_runtime_assets=true`，即最终 adapter 中确实包含两个 host asset
复制步骤。

## 口径

这是 **runtime-assisted**，不是 strict profile-less：

- host assets 来自 `data/service-profiles/ac15-httpd.assets` 的 Tenda NVRAM
  shim 与 NVRAM 数据；
- 结果依赖显式 `MANGO_PROBE_ASSET_ROOTS`；
- Round 17 当时只证明 adapter accepted，尚未进入 dynamic verdict；Round 18
  已运行 32 reports 的 runtime-assisted dynamic；
- 没有改动 AC15 静态 reports 或 truth，也没有新的 recall/precision 结论。

它证明了 FirmCure 的确定性运行时接管路径可以在**不调用 LLM**的情况下，
把上一轮手工验证的资产依赖变成自动修复步骤。

## 测试

- 新增/更新单测：
  - runtime probe 识别 `nvram` 资产别名；
  - 确定性 asset/env 合并、动作插入位置、幂等性；
  - `AutoRepairLoop` 在 LLM 之前自动应用 runtime assets，chat 不被调用。
- Windows 全量：`Ran 862 tests / OK (skipped=8)`。
- VM POSIX 定向：`Ran 174 tests / OK`。
- 6 case 本轮未重跑；Round 12 实测仍为 **21/22**。

## 边界与下一步

- 需要 `MANGO_PROBE_ASSET_ROOTS`，否则 runtime probe 不会产生 host assets，
  也不会触发确定性复制；
- asset roots 中的 host 路径必须对实际执行 adapter 的机器可见；当前 SSH
  pipeline 没有自动把 host 路径映射/传输到远端；
- 该机制只复制 probe 显式列出的 host assets，不负责生成或构建第三方 shim；
- 运行环境必须与 shim 的 guest ABI 匹配（AC15 为 ARM32）；
- 下一步可以用当前 accepted adapter 和 AC15 静态 reports 继续 dynamic，
  但结果仍必须标为 runtime-assisted，不能写成 strict 新固件结果。

## 证据

- `docs/evidence/2026-12-30-ac15-runtime-auto-repair/ac15-runtime-auto-summary.json`
- `docs/evidence/2026-12-30-ac15-runtime-auto-repair/ac15-runtime-auto-accepted.json`
- `docs/evidence/2026-12-30-ac15-runtime-auto-repair/ac15_runtime_auto_test.py`
- `docs/evidence/2026-12-30-runtime-asset-intervention/windows-full-test.log`
- `docs/evidence/2026-12-30-runtime-asset-intervention/vm-targeted-tests.log`
