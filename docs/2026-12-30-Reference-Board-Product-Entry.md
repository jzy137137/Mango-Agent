# TinyEMU RV64 参考板产品入口：`agent.py reference-board`

日期：2026-12-30。`mango.dynamic.reference_board` 的固定 RISC-V 参考板 runner
此前只有独立模块入口；本轮把它接入 `agent.py` 产品 CLI，作为**独立控制组**
命令，不改变任何目标固件动态 verdict、truth 或 recall/precision。

## 入口

```text
python3 agent.py reference-board \
  --temu /path/temu \
  --assets /path/diskimage-linux-riscv-2018-09-23 \
  --out /path/receipt.json \
  --serial-out /path/serial.log \
  --timeout 60 \
  --execution-id a1b2c3d4
```

- 命令在 config 读取前执行，不依赖目标固件配置；
- 复用 `reference_board.main()` / `run_reference_board()`，不新增第二套执行逻辑；
- 支持 `--execution-id`、`--expect-emulator-sha256` 及可选 serial 输出；
- 输出固定控制组 receipt，包含三阶段观察、conditions digest、emulator/assets
  SHA 和 serial log。

## 真实控制组运行

在 VM 上直接使用产品 CLI 运行两次，输入同一 TinyEMU 与 RISC-V 资产：

```text
execution_id run1 = a1b2c3d4
execution_id run2 = a1b2c3d5
conditions_sha256 run1 = d9d18a3475c22f78b3e2f6e462467e1089107781bd771f2446ed494cc34e9fa5
conditions_sha256 run2 = d9d18a3475c22f78b3e2f6e462467e1089107781bd771f2446ed494cc34e9fa5
status = verified（两次）
stages = kernel / userspace / http 全部 observed
serial_bytes = 823（两次）
```

这验证了：

- 产品 CLI 可以启动 TinyEMU 参考板并得到三阶段 verified；
- 相同条件下的 conditions digest 稳定；
- execution_id 不同，receipt 不混淆两次执行；
- emulator SHA（`1e7cb769…`）与 assets SHA 被完整记录。

## 证据

- `docs/evidence/2026-12-30-reference-board-entry/run1.json`
- `docs/evidence/2026-12-30-reference-board-entry/run2.json`
- `docs/evidence/2026-12-30-reference-board-entry/run1.log`
- `docs/evidence/2026-12-30-reference-board-entry/run2.log`
- `docs/evidence/2026-12-30-reference-board-entry/comparison.json`
- `docs/evidence/2026-12-30-reference-board-entry/run.log`
- 历史 runner 证据：`docs/evidence/2026-12-29-reference-board/`

## 口径与限制

- 这是固定上游 RISC-V 参考板控制组，**不是目标路由器固件的整机 rehosting**；
- 仍没有 MIPS/ARM 目标固件的 qemu-system tier B 内核/设备层；
- 自编译 TinyEMU 的 SHA 与 fwmap 已知 prebuilt SHA 不同，未伪同条件；
- 参考板结果不改变任何 firmware dynamic verdict，也不是漏洞、recall 或
  precision 结论；
- 当前测试基线（Round 39）：Windows 全量 `Ran 908 tests / OK (skipped=8)`；
  VM 全量 `Ran 908 tests / OK (skipped=2)`；其中包含参考板 agent CLI 路由测试
  与后续新增的 guard-field corpus 测试。
