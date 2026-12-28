# AC20 通用性修复：runtime profile 误配 + host source 相对路径

日期：2026-12-28。目标：让 AC20 blind 不再被 Tenda 旧 profile 误导。

## 发现

AC20 staged 的 briefing.runtime_profiles 确实包含 2 个 Tenda profile（tenda_cfmd_nvram / learned-...），
并带 host_assets `/home/vboxuser/ac15-rootfs/lib/libnvram_shim.so` 等跨固件路径。根因：
- runtime_profiles.detect_runtime_profiles 只检查 bin/cfmd + etc_ro/init.d/rcS → 把 AC20 当 Tenda
- learned profile 也用粗 signature 匹配
- AC20 实际没有 webroot_ro/nvram_default.cfg、没有 libnvram_shim.so

## 修复

1. Tenda profile 加判别 evidence：必须有 `webroot_ro/nvram_default.cfg`
2. `profile_matches` 支持 `required_files` 且强制存在；learned Tenda profile 加
   `required_files: ["webroot_ro/nvram_default.cfg"]`
3. `AdapterExecutor` 的 copy_host_file 增加 `_resolve_host_source`：
   - 相对 `qemu-mips-static` 若不存在，尝试 `/usr/bin/qemu-mips-static`
   - allowlist 对解析后的绝对路径检查
   - preflight 与 step 共用
4. 测试：ac20-like(without nvram_default)不匹配 Tenda；tenda-like匹配；
   host source 解析；全量 **652 passed / 4 skipped**。

## AC20 blind 重新测试

- v2（profile guard 后）：preflight_failed `host copy source does not exist: qemu-mips-static`
- v3（host source 解析后）：preflight 过；`start_http_service` wait_port 127.0.0.1:80 超时；
  模型返回相同 adapter → duplicate_adapter 停止。
- 下一缺口：旧 AC20 成功靠 `data/service-profiles/ac20-httpd.json`（host 192.168.0.1、bootstrap main.html
  等）；新 pipeline 的 StagedDiscovery/Composer 没接 support_profiles，所以 Composer 仍写 127.0.0.1。
- v1 旧 profile 污染时的 `ac15 host_assets` 失败不再出现。
