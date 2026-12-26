# AC20 第二 truth 函数：endpoint discovery 失败（通用性缺口）

日期：2026-12-27。

在 AC20 C0001 GetParentControlInfo 用同一 auto_loop 自动 crash 成功后，尝试 AC20 truth19
的第二个 queued truth 函数 `formSetPPTPServer`（v7 C0002，2 chains，source websGetVar）。

- `candidate_paths` 产出 11 个候选：
  `/goform/SetPPTPServer`, `/goform/setPPTPServer`, `/goform/setpptpserver`,
  `/SetPptpServerCfg`, `/GetPptpServerCfg`, `/getPptpOnlineClient`, `/setPptpUserList`,
  `/SetPptpClientCfg`, `/GetPptpClientCfg`, `/SetVirtualServerCfg`, `/GetVirtualServerCfg`
- 全部 gdb handler hit False。
- 从 binary strings 补测 `/goform/formSetPPTPServer`、`/goform/formGetPPTPServer` 也 hit False。
- 结论：auto_loop 的闭环依赖“已确认 endpoint + dynamic.json/report 正确”；
  对于 endpoint 未确认的第二函数，**hidden URL 发现是当前通用性的阻塞点**。
- 不把这次当作 no_crash 证据。

证据：`docs/evidence/2026-12-27-ac20-endpoint-discovery-gap/endpoint-discovery.json`


## 候选生成改进（Round 6）

`candidate_paths()` 原先只保留剥掉 `form/from` 前缀后的变体，例如只生成
`/goform/SetPPTPServer`，漏掉 `/goform/formSetPPTPServer`。

现在还会追加原始函数名变体：
- `/goform/formSetPPTPServer`
- `/goform/formSetPPTPServer` 的 lower-first/lower 变体

仍保留 `/goform/setcfm` 等已有路径，并加了测试。AC20 PPTPServer 手工测过这几种
（包括原函数名变体）都 handler=False，所以它仍未解决，但该变体以后对新固件可自动尝试。


## 全 endpoint pool probe

`discover_for_folder` 增加 `stop_on_first`（默认 False；命中 handler 即停止后续候选），
便于拿全部 132 个 page/JS endpoint_pool 直接 probe 而不用等完整 132 次。


## Round 7 更正：endpoint 已找回

上面“blocked”的结论已过时：使用 `endpoint_pool(rootfs)` 的全部 132 个 page/JS URL
做 gdb handler probe，最后命中 `/goform/SetPptpServerCfg`（handler=1），并写回 report。
随后 auto_loop 跑表单 2 条链均 dynamic_no_crash（no_positive），不是 endpoint 失败。

根因：当时手工只把 report.endpoints 传给 candidate_paths，池里相对路径缺 `/goform` 前缀。
