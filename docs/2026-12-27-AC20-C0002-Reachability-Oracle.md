# AC20 C0002：自动 reachability + oracle 细化 no_crash

日期：2026-12-27。

## 新功能

`auto_loop --reachability`（可选，默认关闭）：

- coverage feedback 后如果仍没有 positive，自动调用
  `dynamic_reachability.run_for_folder(..., max_rows_per_chain=1)`
- 用 `request_oracle.classify_attempt` 把最后响应 + gdb 命中 summary 合并成 oracle
- 写进 `auto-loop.json` 的 `oracle` 数组，并保存 `reachability.json`
- 没有 reachability 数据时为 `unknown`，不冒充 no_crash

## AC20 C0002 结果

命令：

```bash
python3 -m mango.dynamic.auto_loop /home/vboxuser/ac20-auto-loop/C0002-a0 \
  --rootfs /home/vboxuser/ac20-rootfs-test-20261104 --reachability --max-rounds 1
```

- chain 2、3：`handler hit=1`
- source / sink 断点不在 report 静态元数据里（unknown）
- oracle: `reached_handler_no_sink`（handler reached；sink 没有证据）
- `valid_for_no_crash=false`
- dynamic_verdicts still dynamic_no_crash=2

因此这次不是 endpoint 没到；是到了 handler 后没有到达/无法证明到达 sink。
下一步要补 source/sink 的静态地址元数据或对 handler 下游做进一步 taint/guard 分析。

证据：`docs/evidence/2026-12-27-ac20-c0002-oracle/{auto-loop,reachability}.json`
