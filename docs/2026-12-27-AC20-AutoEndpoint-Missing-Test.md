# AC20 C0002：endpoint 缺失时 auto_loop 自动发现并成功 crash

日期：2026-12-27。

## 测试

把 AC20 C0002 的 report.json 的 endpoints 清空（模拟缺 endpoint 的 report），
然后只运行：

```bash
python3 -m mango.dynamic.auto_loop /home/vboxuser/ac20-auto-endpoint-missing   --rootfs /home/vboxuser/ac20-rootfs-test-20261104 --run-dynamic --auto-endpoint
```

## 结果

- auto_loop 发现 report 的 endpoint_for 为空
- 自动从 page/JS endpoint_pool 取候选、按 token 排序，gdb probe：
  - `/goform/SetPptpServerCfg` → handler=1，source_sink_function=1
  - 自动 apply 回 report
- 继续 dynamic（no_crash）
- coverage feedback fmt + websGetVar guard fields `endIp/startIp` → 2 条链 crash
- final status=positive

## 新增

- `auto_loop --auto-endpoint` / `auto_batch --auto-endpoint`
- `ensure_endpoint_for_folder()`：report 无 endpoint 时调用 endpoint_pool + candidate_paths +
  discover_for_folder(stop_on_first=True, apply=True)
- 默认关闭，保持旧行为

证据：`docs/evidence/2026-12-27-ac20-autoendpoint-missing-success/auto-loop.json`
