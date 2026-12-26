# DeepSeek 工具循环 AutoProbe 实验（AC68U，未 accepted）

日期：2026-12-26。目的：不用 AC68U 专门 hints，让 DeepSeek 自己用工具看 rootfs/失败 trace、
提出前置、提交 adapter，争取 accepted。

## 实现

host 原型 `runs/deepseek_autoprobe_ac68u.py`：
- 每轮发给 DeepSeek 一条消息，要求返回恰好一个 JSON tool：
  `{"tool":"shell","command":...}` 或 `{"tool":"submit_adapter","adapter":{...}}`
- shell：SSH 到 VM 以 root 执行（base64 脚本），返回压缩输出
- submit_adapter：scp adapter → remote adapter_executor --snapshot → 返回压缩结果
- 预算：fresh run 12 calls/100k tokens，resume 至 24 calls/200k tokens
- 初始 adapter：ac68u_adapter1b.json（真实 compose 结果，非人工解决版）
- 提示中明确要求不要读 mango/dynamic 框架或 evidence hints

## 结果：18 calls / 211,397 tokens，未 accepted

- 首轮 12 calls / 105,752 tokens：
  - 第4轮提交：修到 qemu 路径，随后 `nvram commit` rc-11（/dev/nvram 缺失）
  - 第10轮提交：到 start_httpd 的 wait_port 10s 超时，stderr 见 `/dev/nvram: No such file`
  - 其余回合：大量 strings/ls 看 libnvram
- 第12轮加了通用提示（wait_port supports args.timeout；strace 可用）后续跑：
  - 它开始 strace httpd，并创建 tmp/etc/nvram.conf 等
  - 但 3-shell 软拦截让它连续 4 轮空转（shell_blocked），预算耗尽，没有提交新 adapter
- 没有发现/落实 /var/run、cert/key、wait timeout 40、/login.cgi 等关键前置

## 结论

DeepSeek 工具循环 scaffold 可工作，但它在这 18 轮内**没有**自主发现全部 AC68U 前置，
没 accepted。仍需要 deterministic RuntimeProbeAgent hints 或更好的提示/循环控制。
（v1 pilot 因初始 adapter 误用 solved 版且 WinError 206 无效，已单独存档 invalid_pilot_transcript.json。）
