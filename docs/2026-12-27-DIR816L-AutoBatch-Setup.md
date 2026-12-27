# DIR-816L 2.06.B01：auto-batch 对照准备（未出最终 recall）

日期：2026-12-27（长期目标 Round 2）。

## 旧基线与 truth

- 旧动态触发 ledger：8 个 CVE triggered；handler 去重后 **6 个唯一函数**
  - native (5): authenticationcgi_main, soapcgi_main, genacgi_main, scandir_main, ssdpcgi_main
  - harness-assisted (1): sub_40F700（GetDirectServer，需 pthread patch/runtime state）
- `data/truth-dir816l.json`：functions=6，native/harness 分类分别保存
  - 8 CVEs map 到 6 unique handler；不能按 8 当函数分母
- report 来源（带 dynamic_queue）：
  - authenticationcgi_main: study-authenticationcgi_main-sobj3 (q1)
  - soapcgi_main: study-soapcgi_main-fixed (q2)
  - genacgi_main: study-genacgi_main-fixed (q2)
  - scandir_main: study-scandir_main-sobj2 (q2)
  - ssdpcgi_main: study-206-ssdpcgi_main (q2)
  - sub_40F700: study-fileaccess-sub_40F700-object-dispatch (q1)
- report-only tar: runs/dir816l-baseline-reports.tar.gz

## 环境难点

DIR816L 不是 cfmd+httpd 直接启动：

- bin/HTTPd=mips big-endian (sbin/httpd sha e6f8d5...)
- 需要先起 xmldb daemon，再用 xmldbc -P /etc/services/HTTP/httpcfg.php 生成 /var/run/httpd.conf
- minimal boot 已实测成功：xmldb + xmldbc 生成 1381B config，httpd 启动并监听 192.168.0.1:80
- 但 minimal boot 只有 80；旧触发还需要 8181 WebAccess、49152 UPnP/GENA、UDP1900 SSDP，
  所以需要完整 rcS（或补齐 daemons）才能与 6 函数旧 baseline 可比
- 之前跑完 minimal boot 后 VM SSH 无响应，已 reset 恢复；尚未完成 rcS 自动化

## 已实现的接入支持

- `dynamic_runner.ServiceSession external_service`：不启动/不杀外部已运行服务，只检查端口并请求
- `run_queue external_service` + `use_recipes` 路径支持（existing recipes）
- `auto_loop --use-recipes --external-service`，profile defaults 可传 use_recipes/external_service
- `data/service-profiles/dlink-dir816l-2.06-httpd.json`：
  mips, sbin/httpd sha e6f8... host 192.168.0.1 port80, max_payloads6 timeout4,
  use_recipes true, external_service true
- 测试 616 passed / 4 skipped
- 提交 de3b5bf

## 状态

尚未运行 DIR816L 6-report auto_batch，尚无工具 vs 旧 baseline 数字。
下一步：自动化完整 rcS（多端口）或等价 daemons → 启动 server → auto_batch --external-service，
然后按 5 native + 1 harness 分别给 recall / missing / extra。


## Round 3 修复与结果

- 发现 VM 缺少 data/dynamic-trigger-recipes → 同步后 recipe 被选中
- external_service 时 coverage feedback 会启动失败的 qemu 并杀掉 rcS 服务
  → auto_loop 在 external_service 下跳过 coverage（coverage.skipped=external_service）
- recipe marker 被 auto_loop 的自动 cmd/check 覆盖
  → use_recipes=True 时不再自动生成 cmd/check
- dynamic_runner 的 recipe marker_file 现在无条件 can_exec（GENA callback category=bof 也能确认）
- v3 6-report 仍 0/6：rcS 多端口状态在多次重启后退化（只剩 8181），未拿到最终数字
- 下一次应先 reset VM，干净状态下重做 rcS 再跑


## Round 5

- WebAccess login `/dws/api/Login` 的 resp 是 chunked HTTP body；`_response_json` 直接
  json.loads 在 chunk 尾后 Extra data。已加 `_response_body_text` 去chunk + JSONDecoder.raw_decode
  并加 test_response_json_accepts_chunked_http_body。
- 之后试图 reset→rcS→v5：VM 上 dynamic_runner.py 因 scp 后立刻 reset 未落盘，出现 1245 个 NUL，
  v5 全部 ERROR（0.2s，服务没发请求），不是结果；重传并校验无 NUL。
- 教训：reset 前至少等待落盘；reset 后从干净磁盘重新校验/重传关键模块。
- DIR816L 仍未完整有效对照；v4 partial 1/6（soapcgi_main）是目前唯一有效 positive。
