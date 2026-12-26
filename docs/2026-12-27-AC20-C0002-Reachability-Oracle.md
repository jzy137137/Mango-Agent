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


## 函数级 containment（Round 9）

C0002 report 没有 exact source/sink 断点地址，但 source.location.function_address 和
sink.function_address 都是 `0x478164`。现在 `breakpoints_for` 会 fallback 到函数级角色：

- source_function / sink_function（地址不同时）
- source_sink_function（同一地址，避免同一地址重复 breakpoint）

重跑 auto_loop --reachability 后：

- handler hit=1
- source_sink_function hit=1（0x478164）
- exact source/sink 仍为 None
- oracle 仍为 `reached_handler_no_sink`、valid_for_no_crash=false

含义：包含 source 和 sink 的函数已经被执行，但还不能说 exact source 读取或 sink 调用发生了。
这为下一步在该函数内做地址级/代码级分析提供了直接证据。
