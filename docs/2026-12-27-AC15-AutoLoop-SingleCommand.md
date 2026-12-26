# AC15 formSetCfm 单命令自动闭环

日期：2026-12-27。

## 从手动到自动

之前需要人工：清端口、建 br0、起 cfmd、删旧 guard-probe、跑 coverage。

现在新增：

- `mango/dynamic/runtime_env.py`
  - `detect_requirements()`: cfmd / libnvram_shim.so
  - `ensure_host_address()`: br0 192.168.0.1/24
  - `clear_stale_qemu_httpd()`: 只清理监听该端口的 qemu httpd
  - `start_cfmd()` / `stop_process()`: QEMU_SET_ENV=LD_PRELOAD，等 `/var/cfm_socket`
  - `ensure_proc_mounts()` / `qemu_env()`
- `mango/dynamic/auto_loop.py`
  - 一个入口串起：host 地址 → proc/sys → 清冲突 → 起 cfmd → coverage feedback
    (`include_known_positive=True`) → 写 `auto-loop.json` → 停 cfmd
- `dynamic_coverage_feedback.run_for_folder(... include_known_positive=True)`：
  允许压过旧 `guard-probe.json` 的 positive skip

## 实际运行（无手工起 cfmd）

复制干净 `C0179-a0`（删掉 guard-probe/coverage-feedback），然后只执行：

```bash
python3 -m mango.dynamic.auto_loop /home/vboxuser/ac15-c0179-autoloop-test   --dfilter 0x8000..0xefce0 --only formSetCfm
```

输出：

- `[runtime-env] cfmd ready pid=29737`
- chain 3：guard field 候选 -> `pcs=1872 new=41 status=crash`
- chain 4：同样 `status=crash`
- `{"status":"positive","positive_chains":[{"chain_index":3,"function":"formSetCfm"},{"chain_index":4,"function":"formSetCfm"}]}`

证据：`docs/evidence/2026-12-27-ac15-autoloop/auto-loop.json`

## 测试

- `tests/test_runtime_env.py` 6 个
- `tests/test_auto_loop.py` 2 个
- 全量 585 passed / 4 skipped
