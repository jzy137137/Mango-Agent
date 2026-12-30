# tier B 控制组：TinyEMU RV64 参考板整机观察（第十三轮）

日期：2026-12-29。前十二轮完成了 qemu-user/chroot 层的 init、修复、输入发现、
service identity 和 6 case 回归；这一轮开始实现长期缺口的参考板整机执行层。

## 这轮实现了什么

### 1. 真实参考板资产

下载并校验了上游固件无关参考板材料：

- TinyEMU 2019-12-21 源码：
  <https://bellard.org/tinyemu/tinyemu-2019-12-21.tar.gz>
  - tar SHA256：
    `be8351f2121819b3172fcedce5cb1826fa12c87da1b7ed98f269d3e802a05555`
- RISC-V 启动镜像：
  <https://bellard.org/tinyemu/diskimage-linux-riscv-2018-09-23.tar.gz>
  - tar SHA256：
    `808ecc1b32efdd76103172129b77b46002a616dff2270664207c291e4fde9e14`
  - `bbl64.bin`：
    `293610cea7af6c75e4a8337e16c0d62834becbf31ffd9cca35e0c211602349db`
  - `kernel-riscv64.bin`：
    `293aef345c8e996320de4ca7fc87ff48155a183b3dde00d2f269c8e461b067c5`
  - `root-riscv64.bin`：
    `04c4e67351934c3b81602698adf56f39961f53fe630f2920ad15bc9c12da971b`

下载在 host 侧通过本地代理完成，再复制到 VM；资产与 emulator 不提交到 Git。
本轮本地下载位于 `runs/tinyemu-assets/`，VM 解压/编译目录为
`/home/vboxuser/tinyemu-study/`。

### 2. 编译 TinyEMU

在 Ubuntu 22.04 / gcc 11.4.0 上执行：

```bash
make -j2 CONFIG_FS_NET= CONFIG_SDL= CONFIG_SLIRP= CONFIG_X86EMU=
```

得到：

```text
temu version 2019-12-21, Copyright (c) 2016-2018 Fabrice Bellard
SHA256 1e7cb769a5136fe035c220a8098aab79657abca65a6c238de24b9f6078a52c0d
```

fwmap 记录的已知 prebuilt SHA 是
`0834b0af80937c22f7979920ce7f9c12ad7b68c2f419dfcbbcfde17a9eb93146`；
本次自编译二进制与之不同，因此 receipt 明确记录
`matches_fwmap_known_sha256: false`。两者版本相同、资产 SHA 相同，但不是
同一个 emulator 二进制。后续若要求与 fwmap prebuilt 严格同条件，需要取得或
复现那个二进制，或把本自编译 SHA 作为独立参考板条件。

### 3. 新的 tier B runner

新增 `mango/dynamic/reference_board.py`：

- 固定 TinyEMU RV64 配置（128 MB、`bbl64.bin`、`kernel-riscv64.bin`、
  `root-riscv64.bin`、`console=hvc0 root=/dev/vda rw`）；
- 校验三个资产 SHA，拒绝缺失或摘要不符；
- 调用 `temu -h` 检查版本，记录 emulator 路径、版本和 SHA；
- 使用共享临时目录和相对路径 symlink 创建 emulator config；
- 启动 TinyEMU，等待 guest shell prompt `~ # `，通过串口发送探测命令：
  - 读取 `/proc/1/comm`，输出 `PID1=init`；
  - 配置 guest loopback；
  - 在 guest `/tmp/mango-www` 写执行 token；
  - 启动 guest `busybox httpd`，用 guest `busybox wget` 读取该 token；
- 只保留按顺序匹配的三行阶段证据：
  1. 内核挂载 ext2 rootfs；
  2. `PID1=init`；
  3. `MANGO-RV64-<execution_id>`；
- 生成 `mango-reference-board/1` receipt，包含：
  - `execution_id`、UTC 时间、执行状态和 elapsed；
  - `stages`（kernel/userspace/http 三个 stage 及对应原始行）；
  - `reason`（例如 `probe_finished`）和 serial 字节数/SHA；
  - emulator 版本、SHA 和 fwmap 已知 SHA 对比；
  - 资产 SHA、config、probe URL 和限制说明；
  - `conditions` 和 `conditions_sha256`（包含 config、observation timeout/
    output limit/prompt/HTTP URL/marker、emulator version/SHA、资产 SHA）。

CLI：

```bash
python -m mango.dynamic.reference_board \
  --temu /path/temu \
  --assets /path/diskimage-linux-riscv-2018-09-23 \
  --out runs/reference-board.json \
  --serial-out runs/reference-board-serial.log
```

## 真实运行

在 VM 上对同一组资产连续运行两次：

| run | execution_id | status | reason | stages | conditions_sha256 |
|---|---|---|---|---|---|
| 1 | `a1b2c3d4e5f60718` | verified | probe_finished | 3/3 | `d9d18a34…34e9fa5` |
| 2 | `b1b2c3d4e5f60718` | verified | probe_finished | 3/3 | `d9d18a34…34e9fa5` |

两次 execution_id 不同，但 conditions digests 相同，说明在 emulator、资产、
配置相同的情况下，参考板条件等价。实际阶段行：

```text
[    0.490210] VFS: Mounted root (ext2 filesystem) on device 254:0.
PID1=init
MANGO-RV64-a1b2c3d4e5f60718
```

每轮 TinyEMU 启动约 1 秒，串口日志约 831 字节。

## 测试

- Windows 全量（设置 `MANGO_AC20_BINARY`）：
  `Ran 859 tests / OK (skipped=8)`。
- VM POSIX 定向（init/runtime/repair/pipeline/fuzzer/PoC/taint/conditions/
  reference-board）：
  `Ran 162 tests / OK`。
- 新增 `tests/test_reference_board.py` 共 6 个测试：
  - 三阶段有序匹配；
  - 缺少 stage 的 receipt；
  - 资产 SHA 校验/篡改拒绝；
  - probe 命令 token；
  - POSIX fake emulator 完成三阶段和条件摘要稳定；
  - CLI 写 receipt 与 serial log。
- 两个 POSIX 子进程测试在 Windows 全量中跳过；在 VM 上全部执行通过。

## 这证明什么、不证明什么

证明：

- 固定 RISC-V 参考板能在 TinyEMU 上冷启动；
- 内核挂载、用户空间 PID1、guest 本地 HTTP 读取三个阶段可被程序化观察；
- 每次运行有 execution receipt、资产/emulator SHA、串口证据和条件 digest；
- 相同条件下两次运行得到相同 conditions digest。

不证明：

- 这不是目标路由器固件的整机 rehosting；
- 不是 MIPS/ARM/实际内核/NVRAM/MTD 的 qemu-system 层；
- 不改变 dynamic verdict、6 case、recall/precision 或漏洞结论；
- 尚未接入 `new_firmware_pipeline`；`agent.py` 产品入口已在后续轮次通过
  `reference-board` 子命令接入（见 `docs/2026-12-30-Reference-Board-Product-Entry.md`）；
- 自编译 TinyEMU SHA 与 fwmap 已知 prebuilt SHA 不同。

## 证据

- `docs/evidence/2026-12-29-reference-board/refboard-run1.json`
- `docs/evidence/2026-12-29-reference-board/refboard-run2.json`
- `docs/evidence/2026-12-29-reference-board/refboard-comparison.json`
- `docs/evidence/2026-12-29-reference-board/refboard-run1.log`
- `docs/evidence/2026-12-29-reference-board/refboard-run2.log`
- `docs/evidence/2026-12-29-reference-board/windows-full-test.log`
- `docs/evidence/2026-12-29-reference-board/vm-targeted-tests.log`
