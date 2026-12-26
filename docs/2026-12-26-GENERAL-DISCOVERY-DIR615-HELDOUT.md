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
