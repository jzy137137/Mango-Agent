# Linksys LN1400 1.0.14.216698 — Lua candidates triage progress (2026-12-25)

- Lua scanner: 22 candidate lines, **15 unique functions** (some lines are duplicate sinks in one function).
- Dynamic tested so far:
  - `setup.stopBlinkingNodeLed` (CVE-2026-155219): authenticated JNAP; `delayTimer` schema requires integer;
    public string payload -> `_ErrorInvalidInput`; **not reproduced HTTP**.
  - `device.reboot`: `core/Reboot2`; `deviceUUID` must be valid UUID; non-UUID injection -> `_ErrorInvalidInput`.
  - `bluetooth.btSelfDisconnect`: `BTSelfDisconnect`; `duration` string/string-number -> `_ErrorInvalidInput` (schema numeric).
- Remaining 12 unique functions are not yet dynamically tested; see
  `docs/evidence/2026-12-25-linksys-ln1400-jnap/lua-candidate-triage-progress.json` for the list.
- Note: 22 is line candidates, not 22 independent vulnerabilities.
