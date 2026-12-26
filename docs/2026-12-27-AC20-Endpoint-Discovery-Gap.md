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
