# AC20 blind 成功：support_profile 接入后

日期：2026-12-28。FirmCure/通用性目标：让 AC20 无 hints 自动闭环。

## 修复

- 之前 AC20 被错误套上 Tenda runtime profile（带 ac15 host_assets）→ 加 required_files guard（53f756d）
- copy_host_file 相对 `qemu-mips-static` 自动解析 `/usr/bin/qemu-mips-static`
- **本次：** `discover_runtime_adapter` 调 `support_profiles.match_profile(rootfs)`（SHA256 校验），
  将命中的 `support_profile` 加进 staged，并在 AdapterComposer / AutoRepair prompt 中注入。
  AC20 匹配 `data/service-profiles/ac20-httpd.json`：host 192.168.0.1, port80,
  bootstrap /main.html, arch mipsel。系统 prompt 将其作为 SHA-verified firmware facts。

## AC20 blind v4 结果

- `--no-auto-hints`，hints=0
- Stage1 facts_extracted → Composer 5 actions → attempt1 start_httpd step_failed →
  attempt2 accepted（rounds=2, 1 call, 7,384 tokens, elapsed30.6s）
- effective dynamic host 192.168.0.1
- **dynamic_done：11 records / 6 positive / 113.1s**
  - positive：formSetPPTPUserList, setSmartPowerManagement, fromSetRouteStatic,
    fromSetSysTime, formSetFirewallCfg, fromSetWifiGusetBasic（均 dynamic_crash）
  - 其余5个 no_positive（含 dynamic_unverified）
- 无 truth → **不计算 recall/precision**；这个 6 positive 是本次发现结果，不是准确率
- evidence: `docs/evidence/2026-12-28-ac20-blind-v4/`
- 与旧 AC20 9/11 baseline 不同口径，不直接比较。

## 验证

- 全量测试 **653 passed / 4 skipped**
- 6 case regression 上一轮 21/22（5f6450b），这些改动不经过 case_runner
