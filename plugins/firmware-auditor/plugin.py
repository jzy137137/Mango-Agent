r"""Generated read-only external tool adapter (human review required).

Source: https://github.com/RichJJ98/firmware-auditor
Commit: cc6e25ef5f98777dbf04e36ca9767e26f198d82d
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys

PLUGIN_ID = 'firmware-auditor'
TIMEOUT = 120
SOURCE_REPO = 'https://github.com/RichJJ98/firmware-auditor'
SOURCE_COMMIT = 'cc6e25ef5f98777dbf04e36ca9767e26f198d82d'
CONTENT_MODE = 'detail'
EVIDENCE_CLASS = 'tool_reported'
ENVIRONMENT = {'static': 'passed', 'dynamic': 'not_available'}
ARTIFACTS = {}
LIMITS = ['read-only static posture audit only; no firmware execution', 'permission rules may reflect how a rootfs was extracted; findings are not vulnerability confirmation', 'validated on AC15 rootfs only']
STATIC_SUMMARY = 'firmware-auditor scan complete (hint only)'
SUMMARY_FIELD = None
COMMANDS = {'scan': {'command': ['D:\\chatgpt\\tool-sandbox\\firmware-auditor\\.venv\\Scripts\\python.exe', 'D:\\chatgpt\\tool-sandbox\\firmware-auditor\\cli.py', '{rootfs}', '--format', 'json', '--fail-on', 'none', '--min-severity', 'info'], 'required': ['rootfs']}, 'list_analyzers': {'command': ['D:\\chatgpt\\tool-sandbox\\firmware-auditor\\.venv\\Scripts\\python.exe', 'D:\\chatgpt\\tool-sandbox\\firmware-auditor\\cli.py', '--list-analyzers'], 'required': []}}
PLACEHOLDER = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)}")
SENSITIVE = re.compile(r"(KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL)", re.I)


def _build_command(spec, arguments):
    command = []
    for token in spec["command"]:
        keys = PLACEHOLDER.findall(token)
        missing = [key for key in keys if key not in arguments]
        if missing:
            if any("{" + key + "}" == token for key in missing):
                continue
            raise ValueError("missing command arguments: " + ", ".join(missing))
        command.append(PLACEHOLDER.sub(lambda m: str(arguments[m.group(1)]), token))
    return command


def _clean_env():
    env = dict(os.environ)
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    for key in list(env):
        if SENSITIVE.search(key):
            env.pop(key, None)
    return env


def _summary(data):
    if SUMMARY_FIELD and isinstance(data, dict) and data.get(SUMMARY_FIELD) is not None:
        return str(data[SUMMARY_FIELD])
    if STATIC_SUMMARY:
        return STATIC_SUMMARY
    return ""


def run_tool(tool, arguments):
    spec = COMMANDS.get(tool)
    if spec is None:
        raise ValueError("unknown tool: " + str(tool))
    command = _build_command(spec, arguments)
    proc = subprocess.run(command, capture_output=True, text=True, encoding="utf-8",
                          errors="replace", timeout=TIMEOUT, shell=False, env=_clean_env())
    if proc.returncode != 0:
        tail = ((proc.stderr or "") + "\n" + (proc.stdout or "")).strip()[-1200:]
        raise RuntimeError("tool exited %s: %s" % (proc.returncode, tail))
    raw = (proc.stdout or "").strip()
    try:
        data = json.loads(raw)
    except ValueError:
        data = {"raw": raw[:8000]}
    envelope = {"ok": True, "tool": tool, "result": data,
                "hint_only": True, "provenance": PLUGIN_ID,
                "content_mode": CONTENT_MODE,
                "evidence_class": EVIDENCE_CLASS,
                "environment": dict(ENVIRONMENT),
                "artifacts": dict(ARTIFACTS),
                "limits": list(LIMITS),
                "source": {"repo": SOURCE_REPO, "commit": SOURCE_COMMIT}}
    if CONTENT_MODE == "complete":
        envelope["status"] = "completed"
        summary = _summary(data)
        if summary:
            envelope["summary"] = summary
    else:
        envelope["summary"] = STATIC_SUMMARY or (tool + " ok")
    return envelope


def main():
    request = json.load(sys.stdin)
    tool = request.get("tool")
    arguments = request.get("arguments") or {}
    try:
        result = run_tool(tool, arguments)
    except Exception as exc:
        result = {"ok": False, "summary": str(exc)[:500],
                  "provenance": PLUGIN_ID, "hint_only": True,
                  "content_mode": CONTENT_MODE,
                  "evidence_class": EVIDENCE_CLASS}
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()
