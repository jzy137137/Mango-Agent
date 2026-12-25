# Vulnerability Report

**Title:** Authentication bypass via attacker-controlled HMAC comparison length in the DHMAPI handler of D-Link AQUILA PRO AI M32 (firmware 1.11B02)

**Reported by:** Ziyi Jia (贾梓怡), Northwestern Polytechnical University — 19935646226@163.com  
**Report date:** 2026-12-25  
**Status:** Prepared for private disclosure to D-Link SIRT. Not publicly disclosed.

---

## 1. Summary

D-Link AQUILA PRO AI M32 (hardware revision A1), firmware **1.11B02**, contains an authentication bypass in `/usr/bin/httpd` in its DHMAPI request-authorization path.

The handler `sub_423160` compares the supplied `API-AUTH` digest with the expected HMAC using a length derived from the attacker-supplied value:

```c
v18 = strlen(v20);              // v20 = first space-separated API-AUTH field
if ( strncmp(v21, v20, v18) )   // v21 = expected HMAC
    return 0;
```

Because the comparison length is attacker-controlled, supplying a one-character hex prefix succeeds with probability 1/16. Brute-forcing the 16 possible nibbles gives a valid `API-AUTH` header without knowing the password.

We reached the protected action `GetAdministrationSettings` and received `GetAdministrationSettingsResult=OK` (HTTP 200, 534 bytes) without submitting a password.

## 2. Relationship to existing CVEs

As of 2026-12-25, a NVD keyword search for D-Link M32 returns two records:

- **CVE-2026-112146** — hard-coded MQTT Broker credentials for D-Link E15/M32/R15/R32. This is a different component.
- **CVE-2026-151994** — flupl Upload Handler command injection, old firmware 1.03.01/1.10B02. This is a different handler and vulnerability class.

Neither matches this finding.

**CVE-2026-7554** (D-Link M60, `/usr/bin/httpd`) has the same HMAC-prefix comparison behavior pattern in a different product. Our finding is on **D-Link M32 1.11B02**. We are unsure whether this should be treated as (a) a new CVE for M32 or (b) another affected model/version under CVE-2026-7554. We are sending this report for D-Link/CNA to determine.

This report is separate from our two earlier M32 1.11B02 reports: `/flupl/nodered` upload filename command injection and `/cfgsave/upload` command injection.

## 3. Affected product and firmware

| Field | Value |
|---|---|
| Vendor | D-Link |
| Product | AQUILA PRO AI M32 (hardware revision A1) |
| Firmware | **1.11B02** |
| Firmware file | `M32A1_FW111B02.bin` |
| Firmware SHA-256 | `a3927fd82a8f985ad753a32b19ee944b28bd6e99761f28e71fcf7410daabe242` |
| Target binary | `/usr/bin/httpd` |
| httpd SHA-256 | `da9265da6dcc9f50b76d0a6d9ba578f260427c3f162cbd1abadf354a8a467bd8` |
| httpd details | ELF 64-bit, AArch64, stripped, 812,024 bytes |
| Login endpoint | `POST /DHMAPI/` |
| Protected action reached | `GetAdministrationSettings` |

## 4. Root cause

The M32 `httpd` uses `sub_423160` for DHMAPI HMAC validation. The relevant logic is:

```c
v2  = *(const char **)(request + 248);  // API-AUTH header
// split v2 at the first space:
//   v20 = supplied digest field
//   v19 = supplied timestamp field
...
v18 = strlen(v20);                      // attacker-controlled length
if ( strncmp(v21, v20, v18) )           // v21 = server-computed HMAC
    return 0;
strcpy(session + 0xBC, v19);
session_timestamp = rtime();
return 1;
```

The HMAC contents themselves are not known to an unauthenticated client, but because only the first `strlen(v20)` characters are compared, a one-nibble supplied value (`"0"` .. `"F"`) is accepted with probability 1/16. This is an authentication decision whose comparison length is controlled by the attacker.

A normal protected-action flow first requires a session cookie. Our test obtained that pre-login session from a normal `Login` `Action=request` exchange (no password submitted) and then used the flawed HMAC comparison to pass the protected-action check.

### Mode precondition

Our emulated boot initially had a non-router csman mode, in which the Login action is not permitted by `sub_422C00`; in that mode `/DHMAPI/ Login` returns HTTP 400 from `sub_420D80`.

After we set the mode to **WirelessRouter** (the token returned by `sub_422A80` is `0x40`; in our emulator we changed the return to `0x40` for the test), Login became reachable and the auth bypass worked. The production product is an M32 router; we have not validated this on physical hardware, and we note the lab mode setup transparently.

## 5. Dynamic reproduction

Environment: Ubuntu 22.04 VM, qemu-user AArch64 chroot with the original vendor rootfs and original `/usr/bin/httpd`.

Observed in two independent runs:

1. `POST /DHMAPI/` with `API-ACTION: Login`, body `<Login><Action>request</Action><Username>Admin</Username>...`
   - HTTP 200
   - Cookie 24 bytes, Challenge 40 bytes, PublicKey 40 bytes
2. `GetDeviceSettings`
   - HTTP 200, body 7073 bytes, encrypted API-Content 129 bytes; recovered keystream.
3. Forged `API-CONTENT` for `GetAdministrationSettings`; sent `API-AUTH: <1 hex char> <timestamp>`.
   - prefixes 0..B → HTTP 401
   - one prefix (run 1: `1`; run 2: `2`) → HTTP 200
   - `GetAdministrationSettingsResult=OK`, body length 534
   - parsed fields included `HTTPS`, `RemoteMgt`, `RemoteMgtPort`, `RemoteMgtHTTPS`, `InboundFilter`, `InboundIPRange`

No password was supplied and no password-changing action was performed.

The helper repeatedly tries the 16 one-character hex prefixes; the accepted nibble varies per run because the expected HMAC depends on the timestamp.

## 6. Impact

An attacker able to reach the local management interface can bypass DHMAPI `API-AUTH` validation without a password and invoke protected administration actions. In this test we read `GetAdministrationSettings`; we did not test state-changing actions and do not claim that all such actions are exploitable without further verification.

We have not tested WAN-side reachability and have not used a physical device. Testing was local only in the isolated qemu environment.

## 7. Evidence

Attached contents:

- `raw_http_request.txt` — first Login request template and a browser-captured example
- `m32-runtime-auth-formal.log` — actual successful run log (cookie/challenge sizes, keystream recovery, prefix brute, GetAdministrationSettings 200/OK)
- `m32-runtime-auth-formal2.log` — second independent successful run
- `m32-runtime-profile-integration-20261225.json` — profile, mode patch, result summary
- `m32-four-line-dynamic-comparison-20261225.json` — comparison with published CVEs
- `evidence/m32_runtime_auth.py` and `evidence/m60_dhmapi.py` — helper source used for the local reproduction
- `evidence/m32-http400-differential-patch-20261225.json` — evidence identifying why a non-router mode failed Login
- `evidence/m32-browser-capture-auth-reverse-20261225.json` — real Edge browser capture of the Login request and static handler analysis

## 8. Suggested fix

- Compare the full expected HMAC with a constant-time comparison (`CRYPTO_memcmp`); never use a length derived from the supplied input.
- Reject any supplied digest whose length is not exactly the expected digest length.
- Keep the authentication decision independent of attacker-controlled prefix length.
- After fixing, re-test that one-character and truncated `API-AUTH` values are rejected.

## 9. Coordinated disclosure

We have not published this finding. We request acknowledgement, a ticket/reference number, and D-Link’s assessment, including whether this is a new CVE or a version/model extension of CVE-2026-7554. We are happy to provide further logs or coordinate disclosure.

Kind regards,
贾梓怡
西北工业大学
19935646226@163.com
