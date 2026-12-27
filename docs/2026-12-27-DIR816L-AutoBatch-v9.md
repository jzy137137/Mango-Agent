# DIR-816L v6-v9：已分别确认3个 old positive，自动 multicast route 还没稳定

日期：2026-12-27（长期目标 Round 6）。

## 已确认的 3 个 old-positive functions

1. soapcgi_main — chain4 recipe dir816l-206-soap-service-cmd → exec-confirmed MANGO_PWNED
2. genacgi_main — chain0 recipe dir816l-206-gena-callback-cmd → exec-confirmed（marker wait 生效）
3. ssdpcgi_main — chain0/1 recipe dir816l-206-ssdp-httpst-cmd → exec-confirmed（加 route 后）

## v6 结果

- 6 records, positive 2 = genacgi_main + soapcgi_main, overall 2/6 = 33.3%
- scandir auth flow 成功（chunked parser 生效），但 en overflow no-crash（child SIGSEGV 不自检）
- ssdp no-listener（服务退化）
- authcgi_main 404（无 recipe endpoint）；sub_40F700 no recipe+harness

## ssdp-only 单独验证

- 先 sudo `ip route add 224.0.0.0/4 dev br0`
- ssdpcgi_main --only 2 chains **exec-confirmed**
- 说明 ssdp 失败根因是缺 multicast route，不是 recipe 本体

## 自动 route 尝试

- 新增 runtime_env.ensure_multicast_route()，auto_loop 在 use_recipes +
  host 192.168.0.x 时调用
- v9（ordered: ssdp→gena→soap→scandir→auth→sub，正确 rootfs）：
  - environment.multicast_route_changed=true，但 ssdp 同次仍 no-listener
  - 跑完 ip route 中 224 又消失
  - v9 positive 仍只有 gena + soap（2/6）
  - 说明 route 添加后被移除/或 replace 没有生效，尚需进一步修

## 累计（分次证据）

已分别通过工具确认 3/6 个 old-positive handler：genacgi_main, soapcgi_main, ssdpcgi_main
（native 3/5 = 60%；整体 3/6 = 50%）——但还不能宣称一次一致全量 batch 达到 50%。

## 证据/提交

- evidence: docs/evidence/2026-12-27-dir816l-v9-partial/ (含 ssdp-only-v3-summary)
- 之前 v6 evidence: docs/evidence/2026-12-27-dir816l-v6-partial/
- 本轮代码: runtime_env.ensure_multicast_route + auto_loop call + test
