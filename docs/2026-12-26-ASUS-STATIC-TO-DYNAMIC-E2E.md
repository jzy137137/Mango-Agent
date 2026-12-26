# ASUS RT-AX86U Pro：从头重跑四条静态线 → full Study → 动态结论

日期：2026-12-26。IDA 重新加载 fresh 副本 `httpd_clean_20261226`（sha 与官方 httpd 相同 6fc477...），
multi_scanner 与 full Study 均重新执行。

## 四条线（multi_scanner）

- source→sink：55 candidates（union 与旧一致）
- auth-logic：1928 functions scanned，1416 decompiled，**hits 0**，512 decompile errors
  （coverage warning; 不可宣称整个二进制无该类漏洞）
- credentials：78 hits（启发式 review，低置信）
- dynamic entry：`available=[]`（没有匹配的 dynamic profile）

## Full Study（55/55，rule-only）

- 总链 58
- unresolved 39 / demoted 10 / **review 6** / keep 0
- **dynamic_queue 0**
- review 6: sub_1D7A0, sub_4BAA8, sub_56970, sub_736B8, sub_8BCC0, sub_9488C

## 动态结果

**无动态验证目标**：没有 keep，也没有 dynamic_queue，因此 dynamic_runner 未运行。
静态四条线之后不能用现有队列得到动态漏洞结果（review 不能当漏洞）。

runtime bootstrap 自动化（另一条链）已 accepted：`GET /login.cgi` → HTTP 200 → `/Main_Login.asp`
（见 2026-12-26-asus-e2e 证据），但这不是漏洞动态验证。

证据：docs/evidence/2026-12-26-asus-static-e2e/。
