# LN1400 StopBlinkingNodeLed：request oracle 实际闭环

日期：2026-12-27。

## 环境

- 目标：Linksys LN1400 1.0.14.216698，JNAP `http://linksys.com/jnap/nodes/setup/StopBlinkingNodeLed`
- 从 `rootfs.sqsh` 新解出 `rootfs-actual-loop`
- 运行已有 accepted runtime adapter：lighttpd:8085 + syseventd + CheckAdminPassword3 OK
- Basic admin:admin，`X-JNAP-Authorization`

## 实际请求

| delayTimer | HTTP | result |
|---|---|---|
| `"0"` (string) | 200 | `_ErrorInvalidInput: Invalid string member value for element "delayTimer"` |
| `";id>/tmp/ln1400_oracle_pwn;#"` (string) | 200 | 同上 `_ErrorInvalidInput` |
| `0` (integer) | 200 | `{"result":"OK"}` |
| `1` (integer) | 200 | `{"result":"OK"}` |

## oracle 结果

- 两个 string attempt：`classify_attempt()` → `verdict=invalid_input`，
  `valid_for_no_crash=False`；`schema_hints()` → `type_mismatch`，
  suggested_types = integer/number/boolean/null/array/object
- `typed_variants("0")` 的首个候选 `integer 0` 被实际发送，得到 `OK`
- marker `/tmp/ln1400_oracle_pwn` 不存在，未见 crash
- 这一轮**没有给 LN1400 的该请求采集 gdb handler/sink reachability**，所以 integer
  的结果只有 HTTP OK，oracle 在无 reach 信息时为 `unknown`（不是 no_crash）
- 结论：string payload 在 schema 层就被拒（`invalid_input`），integer 被接受，
  但 integer 不含 shell metacharacter，不能复现 command injection。

## 证据

`docs/evidence/2026-12-27-ln1400-stopblinking-oracle-closed-loop/evidence.json`
