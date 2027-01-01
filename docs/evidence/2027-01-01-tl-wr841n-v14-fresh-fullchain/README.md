# TL-WR841N V14 4.19 Build 261225 — fresh fullchain evidence

Target: TP-Link TL-WR841N V14 (US), firmware 0.9.1 4.19 Build 261225
(release image 2026-12-28). See `firmware.json` for hashes and layout.

`firmware-extract-manifest.json` is the manifest produced by running the updated
`mango.tools.firmware_extract` against the real image (vendor header + embedded
SquashFS xz at 0x100200; 553 inodes; 361 regular files).

## Static

- `static/httpd-functions.txt`: 394 functions from IDA.
- `static/httpd-candidates.json`: 31 overflow/command-sink candidates from `multi_scanner` (sink class).
- `static/httpd-candidates-decomp.txt`: Ghidra decompilation of all 31 candidates.
- `static/httpd-stringrefs.txt`: string-reference scan for `popen`, `/cgi/`, `Referer`, `password`, `login`, `Content-Disposition`, `/tmp/`.
- `static/httpd-http_parser_main.c`: full Ghidra decompilation of the header/multipart parser.
- `static/model-static-input.json` / `model-static-review.json` / `model-static-raw.txt`: candidate excerpts sent to the configured model and its retained review list (6 candidates).
- `static/httpd-auth-scan.json`: round-2 whole-binary auth-logic scan via one bulk Ghidra pass; 273 real functions scanned, 121 import/PLT thunks skipped, 0 hits.
- `static/libcmm-key-decomp.txt`: `dm_fillObjByStr`, `dm_fillStrByObj`, ping/traceroute setters/start functions, `rdp_setObj`, `rdp_action`, `util_execSystem*` with corrected Ghidra base mapping.
- `static/libcmm-oal-ping-decomp.txt`: `oal_startPing` / `oal_startTraceRoute` command construction.
- `static/libcmm-ip6route-decomp.txt`: IPv6 default/static route handlers; `oal_setIp6DefaultRoute` calls shell-injection/parameter checks before `util_execSystem`.
- `static/libcmm-candidates.json`: 165 sink candidates from `multi_scanner` on libcmm.
- `static/ated-key-decomp.txt`, `static/ated-stringrefs.txt`: ated_tp main, command dispatcher, `getCmdResults`, injection filter.
- `static/tddp-stringrefs.txt`: tddp `cmd_enterRfTest` → `system("ated_tp &")`.

## Dynamic

- `dynamic/ated-evidence.json`: stock `ated_tp` launched in chroot; TCP/5000; `ifconfig` baseline plus `;` and `|` filter-bypass payloads created marker files.
- `dynamic/httpd-startup-blocker.json`, `wr-gdb.log`, `wr-strace6.log`, `wr-cos2.log`, `wr-cos5.log`, `wr-cos-strace-excerpt.log`: why the HTTP listener could not be brought up under qemu-user. Round 2 corrected the earlier diagnosis: the `cos` `cmem_initSharedBuff` failure was caused by a stale lab shm key 0x3a9a; after removing it and lab-patching `swRegRead`/`swRegWrite`, `cos` initialized cmem/dm and spawned services but looped on missing `eth0.6`/switch hardware before ever starting `httpd`. Lab-only patches are recorded there; stock binaries were not modified.

## CVE

- `cve/wr841n-nvd-matches.json`: all 54 local-NVD TL-WR841N matches plus applicability notes for v14/4.19 and related ated_tp / ping-traceroute / Host / multipart / GDPR candidates.
