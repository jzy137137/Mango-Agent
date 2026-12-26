# AC15 formSetCfm：从纯静态 report 的完整自动闭环

日期：2026-12-27。

## 输入

- 目录里**只有** `report.json`（从 C0179-a0 复制；没有 dynamic.json、
  guard-probe.json、coverage-feedback.json）
- rootfs `/home/vboxuser/ac15-rootfs`
- 没有手工起 cfmd、没有手工清端口、没有手工删 guard-probe、没传 --binary

## 单命令

```bash
python3 -m mango.dynamic.auto_loop /home/vboxuser/ac15-c0179-from-static-nobinary \
  --rootfs /home/vboxuser/ac15-rootfs --dfilter 0x8000..0xefce0 --only formSetCfm \
  --run-dynamic --arch armel --host 192.168.0.1 --port 80 --bootstrap /main.html \
  --timeout 4 --one-shot --max-payloads 6 \
  --cmd 'touch /tmp/mango_truth35_formSetCfm' --check /tmp/mango_truth35_formSetCfm
```

## 实际输出

- auto_loop 先起环境：`[runtime-env] cfmd ready pid=31505`
- `auto_loop` 自动推断 AC15 二进制 `rootfs/bin/httpd`
- `dynamic_runner` 重跑 initial dynamic：5 个长度 × 2 chain 全部 no-crash
  （`dynamic_no_crash: 2`）
- 接着 coverage feedback 的 guard-field mutation：
  - chain 3 → `pcs=1872 new=41 status=crash`
  - chain 4 → 同样 crash
- 最终 `status=positive`，`positive_chains` 包含 3、4
- 没有改 report/dynamic 原判定；crash 结果在 coverage-feedback 中

## 代码改动

- `auto_loop.run_for_folder` 重排：先起环境，再 `run_dynamic`，再 coverage feedback
- 合并 dynamic 自身 `dynamic_crash`/`dynamic_confirmed` 与 coverage positives
- `auto_loop.infer_binary()`：report 无 binary 时从 rootfs 常见 HTTP server 路径推断
- CLI 增加 host/port/arch/bootstrap/timeout/one-shot/max-payloads/cmd/check/binary
- 测试新增 run_dynamic 顺序/合并与 infer_binary；全量 587 passed / 4 skipped

## 证据

- `docs/evidence/2026-12-27-ac15-autoloop-from-static-nobinary/auto-loop.json`
- 其中 `environment.inferred_binary` 为 `/home/vboxuser/ac15-rootfs/bin/httpd`
- `dynamic.json`、`coverage-feedback.json` 同目录保存

## 仍未全自动

- AC15 还有若干场景参数需输入（arch/host/port/bootstrap/timeout/cmd/check）
- runtime_env 目前只自动处理 cfmd/nvram shim，syseventd/xmldb 等尚未 profile 化
- 还没批量跑 truth35/truth20 等并统计召回/cost
