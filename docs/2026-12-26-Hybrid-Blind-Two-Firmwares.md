# Hybrid Discovery 双固件 blind 测试（0/2）

日期：2026-12-26。对象：
1. **Tenda AC18**（ARM32 little-endian）——从 `ac18.bin` offset 1875180 重新解包 `tenda-ac18-blind/rootfs`
2. **Edimax BR-6478AC V2**（MIPS32 little-endian）——从 `edimax_rootfs.sqfs` 重新解包 `edimax-blind/rootfs`

测试：从不给人工提示的 clean rootfs 开始，只跑通用
`StagedDiscoveryAgent → DeepSeek compose → AutoRepairLoop`。
不提供任何目标-specific 流程、verified observations 或已知 good adapter。

## 结果：0/2 端到端通过，均失败在第一阶段

| target | arch | layout found | stage result |
|---|---|---|---|
| Tenda AC18 | ARM32 LE | **etc_ro/init.d/rcS**（没有 etc/init.d） | `no_service_script` |
| Edimax BR-6478AC V2 | MIPS32 LE | **etc/inittab ::sysinit:/etc/rc.sh**（没有 etc/init.d） | `no_service_script` |

- 两个 `StagedDiscoveryAgent` 返回 `service_script=None`、`status=no_service_script`
- 没有进入 DeepSeek compose，也没有进入 AutoRepairLoop
- DeepSeek 花费：**0 calls / 0 tokens**
- 计时：`elapsed_s=None`（未调模型）

## 根因

`build_rootfs_briefing`/`choose_service_script` 的启动入口搜索目前只覆盖：
- `etc/init.d`
- `etc/rc.d` (rcS)

未覆盖：
- `etc_ro/init.d`（Tenda）
- `etc/inittab` 的 sysinit 指向的 `/etc/rc.sh`（Edimax）

这是泛化缺口：在已成功 LN1400/DIR-615/DIR-825 上能工作的入口假设，对这两个不同布局不成立。

## 下一步

需要把启动入口发现泛化为：
1. `etc_ro/init.d` 及 `etc_ro/init.d/rcS`
2. 解析 `etc/inittab` 的 `::sysinit:` 路径（如 `/etc/rc.sh`）并作为启动候选
3. 对 candidates 做名字/内容 scoring（httpd/lighttpd/web/...）后再选。

本轮是 **blind test**（不据此修改后重测）；后续若补上这些入口再测，将不再是 blind-first 结果。

证据：`docs/evidence/2026-12-26-blind-tenda-edimax/`。
