# DIR-816L v6：chunked auth + marker wait 后的 2/6 partial

日期：2026-12-27（长期目标 Round 6）。

## 结果

- 6 records: positive 2 (genacgi_main, soapcgi_main), no_positive 4
- overall: 2/6 = 33.3%；native baseline 2/5 = 40%；harness 0/1
- positive evidence:
  - genacgi_main chain0 recipe dir816l-206-gena-callback-cmd → **exec-confirmed**
  - soapcgi_main chain4 recipe dir816l-206-soap-service-cmd → **exec-confirmed** (MANGO_PWNED)
- missing: authenticationcgi_main, scandir_main, ssdpcgi_main, sub_40F700
- v6 **仍是 partial**：scandir 后服务退化，ssdp 得到 no-listener

## 新确认

- chunked WebAccess login parser 生效：scandir auth_flows=[{'kind':'dlink_webaccess_v1','ok':True,'login_port':8181}]
- marker wait 生效：GENA callback marker 异步出现后判 exec-confirmed
- scandir en overflow 仍 dynamic_no_crash（旧基线靠 strace child SIGSEGV，当前 dynamic_runner 不自检）
- ssdpcgi_main no-listener（服务退化）
- authenticationcgi_main 404（无 recipe endpoint）
- sub_40F700 无 recipe + harness-assisted

## 提交

- 本结果无新代码，只有 evidence 文档；617? 618 tests already passed before
- evidence: docs/evidence/2026-12-27-dir816l-v6-partial/
