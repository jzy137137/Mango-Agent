# 新固件自动闭环长计划

日期：2026-12-27。Goal: goal-d096d929。

- [x] R1：accepted runtime adapter → 服务 → auto_loop(auto_endpoint) → dynamic verdict
  - 实测 DIR-825 heldout（无 case/profile/recipe/truth）：4 records，0 positive，51.8s
- [ ] R2：接 StagedDiscoveryAgent/build_rootfs_briefing → AdapterComposer（hook 已实现+单测；2026-12-27 真实本地 Qwen 试跑 73s ConnectionResetError，fact_extraction_error，留给下一轮重试/换 config）
- [ ] R3：接 AutoRepairLoop + RuntimeProbeAgent，现场从 rootfs 生成 accepted adapter
- [ ] R4：接静态报告生成/候选发现（无 report 时从 binary 产生 dynamic_queue）
- [ ] R5：对“无 case、无 report、无 adapter”的固件端到端跑出 verdict
- [ ] R6：保留 6 case regression 和所有 tests，整理交付入口

- 2026-12-27 R4: AutoRepairLoop accepted path verified with accepted initial adapter (round 1, no LLM); auto-unmount proc/sys; 6.5G snapshot disk-full incident documented.

- 2026-12-27 R5: real StagedDiscoveryAgent SUCCESS on DIR825 (facts_extracted, etc/rc.d/rcS, 238.1s); AdapterComposer from that staged timed out at 300s (adapter_invalid).

- 2026-12-27 R6: AdapterComposer retry with timeout_seconds=1200 still timed out (adapter_invalid). Need restart llama-server queue and/or reduce max_tokens; not just increase timeout.

- 2026-12-27 R7: composer on fresh 14B c4096 got ConnectionReset (likely context overflow); 14B c8192/7B start did not become ready. Next: shrink prompt.

- 2026-12-27 R8: fresh 14B c4096 compose after restart succeeded: adapter_proposed, actions=5 (max_tokens1200); 512 was truncated. Stage1->Composer now live. Next AutoRepairLoop.

- 2026-12-27 R9: fresh proposed adapter -> AutoRepairLoop via SSH reverse tunnel; LLM repair timed out at 900s (log only attempt1); no accepted yet.

- 2026-12-27 R10: tried online DeepSeek via DPAPI key on host + SSH remote AdapterExecutor; 4 rounds/3 calls budget_exhausted, all failed with FileNotFoundError chroot from literal PATH="$PATH:/etc/ath".

- 2026-12-27 R11: env PATH expansion fix in AdapterExecutor; online DeepSeek progressed past chroot, 4 rounds to rcS rc1 / wait timeout / httpd SIGSEGV; budget_exhausted, not accepted.

- 2026-12-27 END-TO-END SUCCESS on DIR825 heldout: fresh Stage1 -> fresh Composer (adapter_proposed 5) -> online DeepSeek AutoRepairLoop accepted (2 rounds/1 call) -> new_firmware_runner -> auto_loop/auto_endpoint -> dynamic_done 4 records 0 positive. No truth/recall. 631 tests passed.

- 2026-12-28 PRODUCT ENTRY: mango.dynamic.new_firmware_pipeline (local + SSH mode); 4 mock tests; full suite 635 passed.

- 2026-12-28 BLIND: Tenda AC18 blind rootfs, --no-auto-hints (hints=0), auto acceptance; StagedDiscovery facts_extracted -> Composer 4 actions -> DeepSeek repair accepted (rounds2, 1 call) -> dynamic_done 2 records/0 positive (both dynamic_unverified). No truth/no recall. Fixed one_shot override and stale remote result bug; tests 640 pass.
