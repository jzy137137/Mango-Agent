# AC20 formSetPPTPServer：full endpoint_pool 找回 endpoint，dynamic 仍 no_crash

日期：2026-12-27。

## 起因

之前用 `candidate_paths(function, report["endpoints"])` 生成的 11 个候选全部 handler=False，
因此判断 hidden endpoint 是 blocker。但那个池来自 report endpoints，缺少带 `/goform` 前缀的页面 URL。

## 修正

使用 `endpoint_pool(rootfs)` 的全部 132 个 page/JS URL（`page_endpoint_analysis.scan`）直接
gdb handler probe，`stop_on_first=True`：

- 第 132 个候选附近 `/goform/SetPptpServerCfg` → handler=1
- confirmed = `/goform/SetPptpServerCfg`
- 已 `_apply` 写回 report.json

（`webroot_ro/js/pptp_server.js` 的 setUrl 正是 goform/SetPptpServerCfg，但之前 report
endpoints 里的相对路径缺 `/goform`。全 page pool 中带正确前缀。）

## 之后 auto_loop

`python3 -m mango.dynamic.auto_loop /home/vboxuser/ac20-auto-loop/C0002-a0 --rootfs ... --run-dynamic`

- 2 chains：dynamic_no_crash=2
- payload 长度 40/160/64B，共 6 次请求
- status=no_positive，无 crash

这说明 endpoint discovery 解决了，但该 truth 函数当前 payload/guard 下未触发崩溃。

证据：`docs/evidence/2026-12-27-ac20-c0002-fullpool/`


## 后续：自动 reachability + oracle

`auto_loop --reachability` 在 no_positive 后自动跑 gdb reachability：
两条链 handler 均命中（1 次），但 source/sink 断点无静态地址 → oracle
`reached_handler_no_sink`（sink 证据 unknown）。见
`docs/2026-12-27-AC20-C0002-Reachability-Oracle.md`。
