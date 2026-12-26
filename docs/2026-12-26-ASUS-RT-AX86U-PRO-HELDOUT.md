# ASUS RT-AX86U Pro blind test：Stage1 fact_extraction_error

日期：2026-12-26。fresh rootfs 来自 asus-rootfs.tgz。

- ARM32 little endian；有 `/usr/sbin/httpd`、`/usr/sbin/lighttpd`
- `etc/init.d -> rom/etc/init.d`，但没有 rcS/inittab
- `choose_service_script` 低分误选 `rom/etc/init.d/hndmfg.sh` (score 2)
- StagedDiscoveryAgent: fact_extraction_error — model output truncated (finish_reason=length)，elapsed 134.3s
- 还没进 DeepSeek compose / AutoRepairLoop，0 DeepSeek tokens

下一步缺口：ASUS 的 `/sbin/rc`/init 体系没有候选，`hndmfg.sh` 也不该被选。证据见 docs/evidence/2026-12-26-asus-rt-ax86u-pro-heldout/。
