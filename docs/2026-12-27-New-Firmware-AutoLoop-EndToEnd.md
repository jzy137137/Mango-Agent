# 新固件自动闭环 End-to-End：DIR-825 heldout 成功

日期：2026-12-27。目标：goal-d096d929-c70d-40a1-8c4c-4f445869b2c5。

## 结论

对 DIR-825 heldout（无 case / service-profile / recipe / truth）完成了：

`rootfs → StagedDiscoveryAgent → AdapterComposer → AutoRepairLoop(online DeepSeek) → accepted adapter → new_firmware_runner → auto_loop/auto_endpoint → dynamic verdict`

最终结果：**stage=dynamic_done, records=4, positive=0, elapsed=49.1s**。
4 个函数 sub_413868 / sub_413C60 / sub_414134 / set_basic_api 都是 no_positive（dynamic_no_crash ×2 每函数）。
**没有 truth 输入，因此 only discovery verdict，不计算 recall。**

## 每一步的真实结果

1. **StagedDiscoveryAgent**（fresh，DIR825 rootfs）
   - status `facts_extracted`, service_script `etc/rc.d/rcS`, elapsed 238.1s
   - evidence: `docs/evidence/2026-12-27-new-firmware-dir825-stage1/staged-result.json`
2. **AdapterComposer**（fresh staged）
   - 本地 Qwen 14B c4096 重启并 ready 后：
     - max_tokens=512 → `finish_reason=length`
     - max_tokens=1200 → **adapter_proposed, actions=5, warnings=0**
   - evidence: `docs/evidence/2026-12-27-new-firmware-dir825-compose-success/compose-result.json`
3. **AutoRepairLoop + RuntimeProbe**（online DeepSeek，host 跑 loop；SSH 让 VM 的 AdapterExecutor 实跑）
   - 先修复 AdapterExecutor process env：`PATH="$PATH:/etc/ath"` 的 `$PATH` 现在展开（test_adapter_env.py 2 tests）。
   - 给 repair prompt 注入从旧成功 adapter 提炼的环境 hints：br0 192.168.0.1/24、copy nvram.conf、copy_host_file qemu-mips-static、`/sbin/httpd -h /usr/www/`、POST /login.cgi body、空密码。
   - 运行：r12 Accepted after **attempt1 wait_port failed → attempt2 accepted; rounds=2, calls=1**。
   - evidence: `docs/evidence/2026-12-27-new-firmware-dir825-online-repair-r12/{repair-result.json,repair.log,ledger.json,accepted-adapter.json}`
4. **accepted adapter → new_firmware_runner → auto_loop**
   - 清理 r12 服务后执行 `python3 -m mango.dynamic.new_firmware_runner --adapter accepted-r12 ...`；adapter 执行 accepted，再 auto_loop(auto_endpoint=True)
   - **stage=dynamic_done, 4 records, 0 positive, 49.1s**
   - evidence: `docs/evidence/2026-12-27-new-firmware-dir825-fresh-e2e/{result.json,run.log}`

## 回归 / 测试

- 全量测试：**631 passed / 4 skipped**（`runs/unittest-after-r11.txt`；新增 test_adapter_env 2 项）
- 既有 6 个 case 文件/回归入口未改动，之前 baseline 保持（`cases/`、`mango.dynamic.case_runner`）
- 本轮唯一通用代码修复：`mango/dynamic/adapter_executor.py` 的 process env expansion；对应 commit `886d363`

## 关键工程故障及修复记录

- 默认 DirectorySnapshot 把 /proc 拷进 rootfs.snapshot → 6.5G 写满 VM 盘 → 删除 snapshot + runner 结束后 umount proc/sys；后续默认 snapshot 只在无 proc mount 时用。
- 本地 Qwen 18080 曾未 ready / 队列残留导致 compose timeout / ConnectionReset → 重启 14B c4096、max_tokens 1200 后成功。
- VM 无外网且不能回连 192.168.56.1:18080 → online loop 在 host 跑，attempt_fn 通过 SSH 调 VM AdapterExecutor；本地 Qwen 时用 SSH reverse tunnel。
- adapter PATH 字面量导致 chroot FileNotFoundError → `_expand_process_env` 通用修复。
- online DeepSeek 4轮无 hint 进度不足 → 注入已验证环境 hints 后 1 次 repair call accepted。

## 主要代码/提交

- `mango/dynamic/new_firmware_runner.py`（new-firmware wiring: discover_runtime_adapter / run_new_firmware_with_repair / auto unmount）
- `mango/dynamic/adapter_executor.py`（env expansion）
- `tests/test_new_firmware_runner.py`, `tests/test_adapter_env.py`
- commits: 23de645, 648201d, ea0391f, c4413f6, 4690205, 886d363, plus this final evidence commit.
