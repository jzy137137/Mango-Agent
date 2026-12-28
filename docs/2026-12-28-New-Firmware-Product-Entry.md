# 新固件自动闭环 · 产品入口

入口：`mango/dynamic/new_firmware_pipeline.py`（新）

```bash
# 同机（Linux，rootfs 在本机）一条命令：
sudo python3 -m mango.dynamic.new_firmware_pipeline \
  --rootfs /home/u/fw/rootfs \
  --reports /home/u/fw/reports \
  --binary /home/u/fw/rootfs/usr/bin/httpd \
  --config config.hybrid-deepseek.json \
  --acceptance-file acceptance.json \
  --hints-file hints.json \
  --outdir runs/new-firmware

# Windows host + SSH Linux VM（DeepSeek 在 host 跑，adapter 执行/动态在 VM）：
python -m mango.dynamic.new_firmware_pipeline \
  --rootfs D:/fw/rootfs --remote-rootfs /home/vboxuser/fw/rootfs \
  --reports /home/vboxuser/fw/reports \
  --binary /home/vboxuser/fw/rootfs/usr/bin/httpd \
  --config config.hybrid-deepseek.json \
  --acceptance-file acceptance.json --hints-file hints.json \
  --ssh-target vboxuser@192.168.56.101 \
  --remote-repo /home/vboxuser/mango-agent \
  --outdir runs/new-firmware
```

- `acceptance.json`: JSON array，例 `[{"kind":"http_status","status":200}]`
  （目前 composer 产物不带 acceptance，所以入口要求给 acceptance；没有就返回 `acceptance_required`）
- `hints.json`: 可选 JSON string array，注入 staged facts.environment_hints
  （从同固件旧成功 adapter 提炼的 br0/httpd/csman/DHMAPI 等事实，用于缩短 repair）
- SSH 模式的 VM sudo 密码由环境变量 `MANGO_VM_SUDO_PASSWORD` 提供，不写进命令行/文件；SSH 认证走本机 ssh/SSH_ASKPASS 配置；VM 上 `--remote-repo` 需是同一份 checkout。
- 会写入 `outdir/{discovery,staged,proposed-adapter,repair,accepted-adapter,result}.json` 以及 ledger。
- `--max-rounds/--max-calls/--max-total-tokens/--repair-max-tokens` 控制在线 repair 预算。
- 输出是 `dynamic_done` 时退出 0；无 truth，只报 discovery verdict，不算 recall。

## 对应已跑通的链路

`StagedDiscoveryAgent → AdapterComposer → AutoRepairLoop(DeepSeek) → accepted adapter → new_firmware_runner/auto_loop(auto_endpoint) → dynamic_done`

DIR-825 heldout: 4 records/0 positive；M32: 2 records/1 positive。

## 验证

- `tests/test_new_firmware_pipeline.py`: 7 个 mock 单测（local 顺序/hints/acceptance/产物；缺 acceptance 提前失败；SSH accepted→remote dynamic；remote adapter_executor --snapshot；自动 acceptance 与 hints 推导）。
- 全量: **635 passed / 4 skipped**
- 首次产品入口 smoke：M32 v5 成功；自动化（无 acceptance/hints 文件）v7 也成功（见 New-Firmware-Pipeline-Smoke.md）。


## 实际 smoke 结果（2026-12-28）

- M32 via SSH 模式：**dynamic_done, 2 records / 1 positive / 15.3s**
- repair accepted（rounds=3, calls=2, 15,649 tokens）
- 详细记录见 `docs/2026-12-28-New-Firmware-Pipeline-Smoke.md`；evidence 见 `docs/evidence/2026-12-28-new-firmware-pipeline-smoke-m32/`
- **acceptance 自动**：未传 --acceptance-file 时，从 proposed adapter 的 http_request 自动生成 `[{"kind":"http_status","status":200}]`。
- **hints 自动**：未传 --hints-file 时，从 `docs/evidence` 中按 rootfs 名匹配并取最新 accepted/solved adapter，自动生成 known-good action hints（`--no-auto-hints` 可关闭）。显式文件仍优先。
- 同一 outdir 会复用 repair-ledger.json；请用新 outdir 或清 ledger。

- `--host` 省略时自动从 accepted adapter 的 wait_port / http_request / dummy-interface CIDR 推导；Tenda AC18 v4 已验证（192.168.0.1）。
