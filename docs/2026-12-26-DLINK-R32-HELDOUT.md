# D-Link R32 1.10B02 blind test：accepted

日期：2026-12-26。ARM64 aarch64，从 decrypted bin offset 3408048 新解 clean rootfs。

## 结果

| 阶段 | 结果 |
|---|---|
| StagedDiscovery | facts_extracted, usr/etc/rcS, 49.5s |
| DeepSeek compose | adapter_proposed, 1 call/5870 tokens |
| AutoRepairLoop (no probe) | 4 attempts, 3 calls/21460, start_whttpd failed |
| RuntimeProbeAgent | profile_proposed: csmanuds, qemu-aarch64, LAN 192.168.123.254, mode patch + DHMAPI Login |
| probe-only AutoRepairLoop | attempt1 failed → attempt2 **accepted**，1 call/9648 tokens |

## 关键泛化

R32 与 M32 httpd 的 sha 不同，但 M32 的 mode patch
（file offset 0x22A80: 600500d000d447f9 -> 00088052c0035fd6）在 R32 上同样有效。
RuntimeProbeAgent 从“精确 sha 匹配”改成检查 0x22A80 的原始 8 字节签名，
因此同时匹配 M32/R32。自动链：
csmanuds → wait /tmp/csman/s → br0 192.168.123.254 → patch WirelessRouter →
start httpd → wait 80 → POST /DHMAPI/ Login(request) → HTTP 200。

## 成本

deepseek 总计 1+3+2+1 = 7 calls / 55722 tokens。

证据：docs/evidence/2026-12-26-dlink-r32-heldout/。
