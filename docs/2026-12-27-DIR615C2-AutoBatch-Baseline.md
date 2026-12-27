# D-Link DIR-615 C2 3.03RUB21beta06：auto_loop 2/2 report-backed + scenario CVE

日期：2026-12-27（长期目标 Round 8）。

## 旧基线

- auto_loop report-backed old positives (2):
  - sub_411B48 — wps_sta_enrollee_pin /set_sta_enrollee_pin.cgi → command injection
  - sub_411EC4 — ntp_server /ntp_sync.cgi → command injection
- scenario-only old positive (1):
  - get_ping_app_stat — CVE-2021-37388，POST /ping_response.cgi + GET /tools_vct.asp 两段链，201B → SIGSEGV
- 合计 3 个函数级旧 positive；前2个有 report/dynamic_queue，第三个没有 report。

## 自动结果

- 2 个 report-backed reports auto_batch（profile dlink-dir615c2-303, use_recipes）：
  - records 2: both positive
  - truth_tested 2 → **recall 2/2 = 100%**
  - sub_411B48: dynamic_confirmed 1 (chain2), dynamic_no_crash 1 (chain0)
  - sub_411EC4: dynamic_confirmed 1 (chain2), dynamic_no_crash 1 (chain0)
  - elapsed 14.9s
  - get_ping_app_stat truth_untested（没有 report）
- CVE scenario（existing dir615c2_runtime，单命令）：
  - passed true, crash-confirmed, exit -11, length 201
- 合计 3/3 old baseline 均可由工具确认（2 auto_loop + 1 scenario-only）
- 无漏报、无 extra；无完整负例 truth，不声称 precision

## 接入内容

- data/truth-dir615c2.json（3 个函数；reportFns + scenarioOnly）
- data/service-profiles/dlink-dir615c2-303.json
  - mips, sbin/httpd sha 2bc180..., host127.0.0.1:80, use_recipes true
- data/dynamic-trigger-recipes/dlink-dir615c2-3.03.json
  - WPS recipe: login pre_request + /set_sta_enrollee_pin.cgi body + marker /tmp/d615_wps_marker
  - NTP recipe: login pre_request + /ntp_sync.cgi body + marker /tmp/d615_ntp_marker
  - login: admin/empty frontend base64 fields via POST login.cgi
- 使用 ServiceSession 直接启动 httpd (-h /www -p 80)，不需要 rcS/external_service

## 证据

- docs/evidence/2026-12-27-dir615c2-autobatch/batch-summary.json
- docs/evidence/2026-12-27-dir615c2-autobatch/batch.log
- docs/evidence/2026-12-27-dir615c2-autobatch/cve-scenario.json
- docs/evidence/2026-12-27-dir615c2-autobatch/comparison.json
