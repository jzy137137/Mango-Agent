# Runtime hook：配置化动态补丁

日期：2026-12-22。把之前为 Tenda AC18 临时做的两个二进制 patch，改造成
Mango 动态流程里可复用的 `--hook-file`。

## 用法

```powershell
python -X utf8 agent.py --config <config.json> dyn <run_dir> `
  --binary <original-httpd> --rootfs <rootfs> --host 192.168.0.1 `
  --bootstrap /main.html --timeout 4 --max-payloads 5 --no-retry `
  --hook-file hooks/tenda-ac18-wps-start-route.json
```

可以重复 `--hook-file`，按出现顺序应用。原二进制不会改；运行目录下会生成：

- `runtime_hook/<binary>.hooked`：hooked 副本
- `runtime_hook/runtime_hook.json`：原 hash、hook 后 hash、每条 patch 的
  offset / expect / write / note

`dynamic.json` / `dynamic.md` 会记录 `runtime_hooks` 元数据。`dynamic.json`
的 `measurements.binary` 是实际执行的 hooked 副本，`measurements.binary_sha256`
是 hook 后 hash；原二进制及 hash 保存在 `runtime_hooks.original_binary` /
`original_sha256` 中。

当给出 rootfs 时，hooked 副本还会被复制到
`<rootfs>/tmp/mango-runtime-hook/<原文件名>`，这样 `find_runtime` 仍会选
`chroot+qemu-arm` 而不会退回 qemu-arm-static；原 `runtime_hook/` 副本作为
可审计证据保留。

## hook 文件格式

```json
{
  "schema": "mango-runtime-hook/1",
  "name": "tenda-ac18-wps-start-route",
  "target_sha256": "addecb1e...e0f70d388",
  "description": "为什么改、期望的运行时效果",
  "patches": [
    {
      "offset": "0x35f8",
      "expect": "bcc20900",
      "write": "2ca40900",
      "note": "handler pointer: ..."
    }
  ]
}
```

字段：

- `target_sha256`：**原始**二进制 SHA-256；不匹配直接拒绝
- `offset`：文件偏移，支持 `0x` 字符串或整数
- `expect` / `write`：十六进制字节串（长度必须相等）
- `description` / `note`：为什么打这个补丁，写进运行证据
- `schema`：`mango-runtime-hook/1`

## 安全边界

- 原文件只读，绝不原地修改
- 校验原始 SHA-256，版本不同会 fail closed
- 每个 patch 都要求 `expect` 字节完全匹配；不匹配直接抛 `HookError`
- offset 和长度越界直接拒绝
- `dynamic.json` 明确记录 `runtime_hooks`，不能把 hook 结果说成原版二进制结果
- 多个 hook 按 `--hook-file` 顺序串行应用；后一个 patch 的 `expect` 校验
  前面改过的当前字节
- 这是人工审核后的确定性补丁，不是自动漏洞发现；需要补 gdb reachability证据
  时，可在 `dyn` 同时加 `--verify-hook`（自动对 dynamic_no_crash /
  dynamic_unverified 链跑 gdb reachability；结果写入 dynamic.json 的
  `hook_verification`，并要求所有选中链的 handler 均命中），或单独跑
  `agent.py reachability <run_dir> --all`

## 已提交的两个 AC18 hook 配置

- `hooks/tenda-ac18-wps-start-route.json`
  - 把重复注册时被覆盖的 handler 指针改回 `formWifiWpsStart`
  - offset `0x35f8`：`bcc20900` → `2ca40900`
- `hooks/tenda-ac18-wan-loop.json`
  - 把 `atoi(wans.flag)` 的 `BL` 改成 `MOV R0,#2`，强制循环 2 次以进入
    `sub_7343C`
  - offset `0x6c5b4`：`7f6cfeeb` → `0200a0e3`

两个 hook 都已在 Tenda AC18 上通过 `agent.py dyn --hook-file` 端到端回归；
`dynamic.json` 中确认出现 `runtime_hooks`。加上新的 `--verify-hook` 后，
两次实际跑都得到 `hook_verification.status=verified`：

- `formWifiWpsStart`：1 条 `dynamic_no_crash`，handler 1/1 链命中
- `sub_7343C`：重跑时 `wanMTU=512B` 出现 SIGSEGV，重复确认 3 次中 2 次
  crash → `intermittent_crash`；chain 2 仍 no-crash

## 测试

`tests/test_runtime_hook.py` 覆盖：

- 正常 patch 生成副本和 metadata、原文件不变
- target SHA 不匹配 fail closed
- expect 字节不匹配 fail closed
- 越界 patch 拒绝
- 多 hook 顺序应用
- `run_for_folder(hook_files=...)` 传入 hooked hash 与 staged rootfs copy

全量测试：**358 passed（2 skipped）**。
