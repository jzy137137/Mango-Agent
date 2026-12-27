# 新固件自动闭环 Round 4：AutoRepairLoop accepted + auto_loop 真实走通；VM 6.5G snapshot 事故修复

日期：2026-12-27（goal-d096d929 Round 4）。

## 结果

在 DIR-825 heldout（无 case/profile/recipe/truth）上，用 stored staged facts + zero_hint accepted adapter 走：

`AutoRepairLoop` → accepted (round 1, 1.2s) → `auto_loop(auto_endpoint=True)` → 4 records, 0 positive, 51.4s

`runtime_repair: {status: accepted, rounds: 1, elapsed_s: 1.2}`
`records: sub_413868 / sub_413C60 / sub_414134 / set_basic_api` 均为 `dynamic_no_crash`（每函数 2 链）。
无 truth，不计 recall。

## 为什么之前卡住/VM 失联

1. 默认 AutoRepairLoop 使用 `DirectorySnapshot` → `cp -a rootfs`。
2. `auto_loop` 把 host `/proc` mount 到 rootfs/proc 后没卸载；snapshot 拷贝 `/proc` 导致 6.5G 数据。
3. VM 根盘被写满 100%：
   - 登录 console 出现但 sshd 不启动
   - 0 字节日志
   - reset/poweroff 后 ssh 仍失效
4. 通过 `VBoxManage screenshotpng` + Windows OCR 发现 VM 停在 login；
   用 CUA `pressKey`（typeText 对 VirtualBox 无效）逐键登录 console，`sudo systemctl start ssh`；
   ARP 中 VM 从 .100 又回到 .101 后 SSH 恢复。
5. 用 `sudo du` 找到 root-only 的 `rootfs.snapshot` = **6.5G**；删除后根盘 30G→23G free 5G。
6. 根因修复：`new_firmware_runner` 在动态结束后自动 `umount -l rootfs/proc` 和 `rootfs/sys`；
   AutoRepairLoop 使用 no-snapshot 自定义 attempt_fn。

## 现在接通的段

- accepted adapter → AutoRepairLoop accepted path → auto_loop(auto_endpoint) → dynamic verdict
- 使用初始 accepted adapter 时第一轮 accepted，不调用 LLM；
- 还没有：真实从失败 adapter 经 LLM repair 首次 accepted，也还没接 Stage1 StageCompse live。
