# DIR-816L index.cgi：multipart CONTENT_TYPE 动态 SIGSEGV

日期：2026-12-23。目标是验证 `index.cgi` 的 keep + dynamic_queue 候选
`_read_multipart_form_data`（地址 0x408f24）。

## 静态链

- source：`getenv("CONTENT_TYPE")`
- sink：`strcpy(v91, v49)`
- `v91`：`char v91[1024]`
- 调用者 `get_cgi_param` 在 POST 且 CONTENT_TYPE 以
  `multipart/form-data` 开头时调用 `_read_multipart_form_data(...)`
- 所以请求：`POST /index.cgi`，`Content-Type: multipart/form-data; boundary=<A*n>`

## 动态观察

使用 Python http.client 对运行中的 DIR-816L rootfs3 httpd 发送请求，boundary
长度递增：

| boundary 长度 n | HTTP | body 长度 |
|---:|---:|---:|
| 16 | 200 | 160（登录页） |
| 1010 | 200 | 160 |
| 1100 | 200 | 160 |
| 1500 | 200 | 160 |
| 2000 | 200 | 160 |
| 2500 | 200 | 0 |
| 3000 | 200 | 0 |
| 3500 | 200 | 0 |
| 4000 | 200 | 0 |
| 16（之后） | 200 | 160（仍正常） |

## strace 证据

用 `strace -f -e trace=wait4 -p <httpd pid>` 附着到 httpd，再分别发 n=16 和
n=2500：

- n=16：所有 CGI 子进程正常退出 0
- n=2500：子进程 5886 收到：

```
SIGSEGV {si_signo=SIGSEGV, si_code=SEGV_ACCERR, si_addr=0x7c914141}
```

地址低两位是 `0x4141`（A 的重复），与 boundary 的 A 填充一致。正常 n=16
请求之后仍能返回登录页，说明崩溃是在处理请求的 CGI 子进程中，httpd 本身继续
工作。

## 当前结论与限制

- `_read_multipart_form_data` 的 `CONTENT_TYPE -> strcpy` 是**真实可控的
  动态崩溃候选**，不是猜测 `/goform/...` 路径的那种 dry-run。
- 已观察多次 boundary length ≥2500 的空 body；n=2500 有 SIGSEGV 证据。
- 还没有做 `agent.py crash-confirm` 的独立逐条重复/最小边界二分，也尚未
  把报告 dynamic_queue 回填成 dynamic_crash JSON；所以精确最小 offset 未知。
- 记录为 `dynamic_crash (manual)`，不是最终 `crash-confirm reproducible`。

证据：
- `docs/evidence/2026-12-23-dir816l-indexcgi-static/multipart_contenttype_crash.json`
- `docs/evidence/2026-12-23-dir816l-indexcgi-static/multipart_wait.trace`

## 复现与阈值

- 交替序列 n=16,2500 重复 3 次：n=16 全部 200/160；n=2500 全部 200/0
- strace wait4 记录 **SIGSEGV_COUNT=3**（3 次 2500 各一次信号）
- 每个 2500 后 n=16 仍恢复登录页 160，httpd 未整体挂掉
- 阈值粗测：n=2000、2050 约 200/160；n=2070、2090、2100 已 200/0
  （阈值受栈布局影响会波动；还要在固定重启条件下二分求最小 offset）
- 证据：`multipart_wait_repeat.trace` 和 `multipart_contenttype_crash.json`
