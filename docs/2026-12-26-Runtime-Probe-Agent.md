# RuntimeProbeAgent v0：从失败证据自动提出 runtime 前置

日期：2026-12-26。

## 它做什么（无模型调用，确定性推理）

输入：clean rootfs、staged briefing、之前的失败 trace、asset roots。

从证据推导：
- 从 init/profile 的 `cp ... /src/* /dst` 行生成 `copy_tree`
- 从 rcS `xxx &` 与 HTTP server 二进制里的引用，推断必须先起的 daemon（Tenda: cfmd），并从 daemon 二进制 strings 找 `/var/cfm_socket`
- 在文本/二进制里找 LAN IP（Tenda: 192.168.0.1）和 bridge 名（br0）→ `ensure_dummy_interface`
- 对识别到的 daemon 找 `libnvram_shim.so` / `nvram-clean.bin` host asset，并给 cfmd/httpd 注入 `QEMU_SET_ENV=LD_PRELOAD=/lib/libnvram_shim.so`
- 若 HTTP server 是 Boa `/bin/webs`，自动提示不要用 busybox httpd
- 若 rootfs 的 `dev/mtdblock*` 是设备节点，寻找**同 server 二进制 sha** 的 donor rootfs，从它复制真实 flash 数据
- 输出 runtime_profiles 兼容 profile：signature / required_steps / host_assets / probe_steps / notes

## 验证

使用之前 **没有 runtime_profiles** 的失败 trace 作为输入：

- Tenda：probe profile `probe-275001474b`，signature 与 learned 相同；probe-only AutoRepairLoop **accepted**，3 rounds，2 calls / 11645 tokens
- Edimax：probe profile 修正 Boa 检测后 `probe-84b81f8f6a`，signature `bin/webs,etc.tmp`；probe-only AutoRepairLoop **accepted**，2 rounds，1 call / 4839 tokens
- 说明：生成 profile 后把 staged briefing 的 runtime_profiles 设为 probe 输出，AutoRepairLoop 就用它修复到 accepted；不再依赖手写 runtime_profiles.py。

## 测试 / 证据

- tests/test_runtime_probe_agent.py（rcS copy/daemon/socket/IP 推导、Boa 检测）
- docs/evidence/2026-12-26-runtime-probe-agent/
