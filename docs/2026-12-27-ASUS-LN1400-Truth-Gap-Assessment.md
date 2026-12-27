# ASUS RT-AC68U / RT-AX86U Pro / Linksys LN1400：无函数级 truth，拒绝虚构 recall

日期：2026-12-27（长期目标 Round 12）。

## 结果总表

| 固件 | reports | chains | keep | review | dynamic_queue | truth | auto_loop recall |
|---|---:|---:|---:|---:|---:|---|---|
| ASUS RT-AC68U 3.0.0.4.386.52102 | 31 | 41 | 0 | 6 | 0 | none | N/A |
| ASUS RT-AX86U Pro 3.0.0.6.102_37436 | 55 | 58 | 0 | 6 | 0 | none | N/A |
| Linksys LN1400 1.0.14.216698 | 0 | n/a | 0 | n/a | 0 | partial unit-only | N/A |

## ASUS RT-AC68U

- full-static-summary: 31/31 completed; unresolved16, demoted9, review6; keep_chains=0; dynamic_queue=0
- review functions: sub_1A3C0, sub_3369C, sub_3F778, sub_3F85C, sub_4B118, sub_5EF54
- CVE truth 评估没有确认适用的函数级 truth；NVD 条目覆盖旧版本/不是可直接当 truth
- runtime probe accepted（GET /login.cgi 200）不等于漏洞动态验证
- 因此 **不跑 auto_loop（无队列），不报告 recall/precision**

## ASUS RT-AX86U Pro

- full-static-summary: candidates 55, reports55, unresolved39/demoted10/review6, chains58, dynamic_queue0, keeps[]
- review: sub_1D7A0, sub_4BAA8, sub_56970, sub_736B8, sub_8BCC0, sub_9488C
- auth_logic_scan: 1928 scanned / 1416 decompiled / 512 errors / 0 hits（coverage caveat）
- runtime bootstrap accepted（GET /login.cgi -> HTTP200 -> Main_Login.asp）不是漏洞动态验证
- **无函数级 truth / 无 queue → 不报告 recall/precision**

## Linksys LN1400

- 没有 ELF report 集（reports=0，dynamic_queue=0）
- 只有 StopBlinkingNodeLed 一个 JNAP action oracle closed loop：
  - delayTimer string "0" / ";id>/tmp/ln1400_oracle_pwn;#" -> HTTP200 `_ErrorInvalidInput`
  - delayTimer integer 0 / 1 -> HTTP200 `{"result":"OK"}`
  - 无 marker、无 handler/sink reachability → oracle unknown，不是 no_crash
- 更早的 Lua 直接调用 `setup.stopBlinkingNodeLed(sc,{delayTimer=...})` 能创建 marker（函数级 unit probe），
  但不是 HTTP/JNAP 端到端，也未进入 report queue
- **不可计算 recall/precision**；不能把 OK 当漏洞 confirmed

## 证据

- data/truth-gap-asus-ln1400.json
- runs/asus-rtac68u-20261221/full-static-summary.json
- runs/asus-rt-ax86u-pro-20261225/full-static-summary.json
- docs/2026-12-26-ASUS-RT-AX86U-PRO-HELDOUT.md / docs/2026-12-26-ASUS-STATIC-TO-DYNAMIC-E2E.md
- docs/evidence/2026-12-27-ln1400-stopblinking-oracle-closed-loop/evidence.json

## 2026-12-27 Round 3 复核

重新核对同一 report/Evidence 文件后结论不变：ASUS AC68U 31 reports/41 chains/keep0/queue0；AX86U Pro 55/58/keep0/queue0；LN1400 无 ELF report，StopBlinkingNodeLed 仍只有 string invalid_input 与 integer OK，无 marker/handler reachability。无新 truth，**recall/precision 仍不计算**。
