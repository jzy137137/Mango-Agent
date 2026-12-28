# AC20 **profile-less** blind 成功（2026-12-28）

## 输入/口径

- host rootfs：D:/chatgpt/ac20-reference/squashfs-root（clean D 提取）
- VM rootfs：`/home/vboxuser/ac20-rootfs-clean-20261228`（由 D clean 重传；补了 179 个 symlink 和 /dev 节点）
- reports：/home/vboxuser/ac20-auto-batch-v7/reports（11 个带 queue）
- **--no-support-profile --no-runtime-profiles --no-auto-hints**，hints=0
- result：support_profile_used=false, runtime_profiles_used=0, profile_assisted=false, auto_hints_used=false
- 无 truth → 不报 recall/precision

## 新增 M2 通用线索

`build_rootfs_briefing` 现在调用 `extract_network_host_hints(root, all_files)`：
从 default/config 文件中找 key 同时含 `lan`+`ip` 的值（AC20: `webroot_ro/default.cfg` 的 `lan.ip=192.168.0.1`），
写入 `briefing.network_host_hints`，送 Composer + repair payload。不按固件名、不读 support_profile。

## 结果

- Stage1 facts_extracted → Composer → attempt1 step_failed start_http_service →
  attempt2/3 step_failed → **attempt4 accepted**（rounds=4）
- `effective dynamic host: 192.168.0.1`（来自 network_host_hints + accepted adapter）
- **dynamic_done：11 records / 6 positive / 113.0s?**（见 result.json elapsed_s）
  - positive 6 个（dynamic_crash）
- 这是第一台 **profile-less** 成功；与 v4（support_profile-assisted）不同。

## 证据

- docs/evidence/2026-12-28-ac20-strictblind-clean-v5/
- `docs/evidence/2026-12-28-ac20-strictblind-clean-v4/`（前一轮失败：只差 host hint）
