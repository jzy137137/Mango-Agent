# FirmCure rootfs 内部 NVRAM 生成：负向结果

日期：2026-12-30。目标是评估能否不复制 host `nvram`，直接从 AC15 rootfs 内的
默认配置生成 `/dev/nvram`，推进 FirmCure 式 rootfs 内部资源生成。

## 尝试

- rootfs：`ac15-rootfs-clean-round39` 副本；
- 内部默认来源：
  - `webroot_ro/nvram_default.cfg`
  - `webroot_ro/default.cfg`
- 生成结果：1795 个唯一 key、43,670 bytes（另有 `default_url.cfg` 含
  `urlgroup.*`，但与本轮 NVRAM 目标不匹配）；
- host `nvram` asset：4,885 个唯一 key、142,027 bytes；与内部默认配置仅
  789 个 key 相交，缺少 4,096 个 key；
- rootfs 的 `/bin/nvram`、`/bin/envram` 仅支持 get/set/show/commit/dump，
  没有从默认配置自举完整 NVRAM 的命令。

## 测试

把 accepted adapter 的 host nvram copy 替换为 `write_text /dev/nvram`，
并预先把 shim 放入 rootfs（避免 direct runner 的 host-shim allowlist 干扰
本实验）后运行：

```text
write_text /dev/nvram = ok
cfmd socket /var/cfm_socket = 出现
cfmd log = 反复 "cfmd recv segv signals and reboot the system"
httpd log = 最终 "webs: Listening for HTTP requests at address 192.168.0.1"
wait_port 80 = timed out
stage = runtime_failed
failed_action = start_http_service
```

## 结论

- 仅由 rootfs 默认配置生成的 NVRAM 不足以让 CFM/httpd 稳定启动；
- 当前 AC15 仍需要外部/已记录的 host `nvram` asset，故仍属于
  **runtime-assisted**，不能宣称 FirmCure rootfs 内部资源生成已完成；
- 本轮没有修改产品动态判定或 runtime probe 行为；这是负向可行性证据，
  避免后续重复走同一路径；
- 后续若要做，需要从真实固件默认初始化/自举机制生成完整 NVRAM key 集，
  而不是简单拼接当前 `.cfg` 文件。

## 证据

- `docs/evidence/2026-12-30-internal-nvram/test_internal_nvram_acceptance.py`
- `docs/evidence/2026-12-30-internal-nvram/summary.json`
- `docs/evidence/2026-12-30-internal-nvram/run.log`
- `docs/evidence/2026-12-30-internal-nvram/process.log`

## 后续修正（Round 35）

Round 35 对 host NVRAM 做了键级差异实验：host 有而 rootfs 默认配置没有的
4,096 个键中，4,090 个是 `vlan<N>ports` 占位（大多为空），另有三个 MAC 键
（`et0macaddr`、`0:macaddr`、`1:macaddr`）和 `default_nvram`、`mes`、
`redirect_flag`。真实变体实验显示：

- 仅补 VLAN 占位、`default_nvram`、`mes`、`redirect_flag` 仍会 segv；
- 只补三个确定性合成 MAC 键，cfmd 即稳定且 httpd 监听 80；
- 产品化后已用内部生成 NVRAM（1,800 键）替代 host NVRAM 数据，完成真实
  AC15 全量 32-record / 12-positive dynamic（与既有结果逐个 positive 函数
  相同），并验证 `write_nvram_defaults` 真实步骤烟测。

因此本文的“仅默认配置不够、不能用内部生成”结论被修正为：
**默认配置 + 三个 MAC 占位键足以在当前 AC15 上生成可用 NVRAM**；但 AC15
仍使用 host `libnvram_shim.so`/`LD_PRELOAD` 且复用 accepted adapter，仍属于
runtime-assisted，不是 strict。详见
`docs/2026-12-30-AC15-Internal-NVRAM-Generation.md`。
