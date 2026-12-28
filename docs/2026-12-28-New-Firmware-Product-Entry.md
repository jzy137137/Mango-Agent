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

- `tests/test_new_firmware_pipeline.py`: 4 个 mock 单测（local 顺序/hints/acceptance/产物；缺 acceptance 提前失败；SSH accepted→remote dynamic；remote adapter_executor --snapshot）
- 全量: **635 passed / 4 skipped**
- 注意：本次新增入口本身只做了 mock 单测，没有再用 CLI 重新真跑一次；其底层各段在 R8-R13 已有真实 evidence。下一步应使用新 CLI 在 M32 或 DIR825 上做一次 smoke run。


## 实际 smoke 结果（2026-12-28）

- M32 via SSH 模式：**dynamic_done, 2 records / 1 positive / 15.3s**
- repair accepted（rounds=3, calls=2, 15,649 tokens）
- 详细记录见 `docs/2026-12-28-New-Firmware-Pipeline-Smoke.md`；evidence 见 `docs/evidence/2026-12-28-new-firmware-pipeline-smoke-m32/`
- 注意：acceptance/hints 仍为手工文件；同一 outdir 会复用 ledger，请用新 outdir 或清 ledger。
