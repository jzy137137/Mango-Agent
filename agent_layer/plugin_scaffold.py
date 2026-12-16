"""Generate a reviewable plugin scaffold for a validated external tool.

The scaffold is a starting point, not an automatic integration. It only writes
when --approve-write is used; generated adapters are read-only subprocess
wrappers that mark results as hint_only and keep the external command as a
list (no shell).
"""
from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PLUGIN_ID = re.compile(r'^[a-z][a-z0-9_-]{0,47}$')
TOOL_ID = re.compile(r'^[a-z][a-z0-9_]{0,47}$')
PLACEHOLDER = re.compile(r'\{([A-Za-z_][A-Za-z0-9_]*)\}')
ALLOWED_TYPES = {'string', 'integer', 'boolean', 'object', 'array'}


def validate_spec(spec):
    if not isinstance(spec, dict):
        raise ValueError('spec must be an object')
    pid = spec.get('id')
    if not isinstance(pid, str) or not PLUGIN_ID.fullmatch(pid):
        raise ValueError('spec.id must match [a-z][a-z0-9_-]{0,47}')
    for field in ('name', 'description', 'repo', 'commit'):
        if not isinstance(spec.get(field), str) or not spec[field].strip():
            raise ValueError(f'spec.{field} must be a non-empty string')
    timeout = spec.get('timeout_seconds', 30)
    if type(timeout) is not int or not 1 <= timeout <= 300:
        raise ValueError('spec.timeout_seconds must be an integer in 1..300')
    mode = spec.get('mode', 'detail')
    if mode not in {'detail', 'complete'}:
        raise ValueError("spec.mode must be 'detail' or 'complete'")
    if spec.get('environment') is not None and not isinstance(spec['environment'], dict):
        raise ValueError('spec.environment must be an object')
    if spec.get('artifacts') is not None and not isinstance(spec['artifacts'], dict):
        raise ValueError('spec.artifacts must be an object')
    if spec.get('limits') is not None and not isinstance(spec['limits'], list):
        raise ValueError('spec.limits must be a list')
    summary = spec.get('summary')
    if summary is not None and summary is not False and not isinstance(summary, str):
        raise ValueError('spec.summary must be a string or false')
    if spec.get('summary_field') is not None and not isinstance(spec['summary_field'], str):
        raise ValueError('spec.summary_field must be a string')
    tools = spec.get('tools')
    if not isinstance(tools, list) or not tools:
        raise ValueError('spec.tools must be a non-empty list')
    if mode == 'complete' and len(tools) != 1:
        raise ValueError('complete mode expects exactly one run tool')
    seen = set()
    for item in tools:
        if not isinstance(item, dict):
            raise ValueError('each tool must be an object')
        name = item.get('name')
        if not isinstance(name, str) or not TOOL_ID.fullmatch(name) or name in seen:
            raise ValueError(f'invalid or duplicate tool name: {name!r}')
        seen.add(name)
        if not isinstance(item.get('description'), str) or not item['description'].strip():
            raise ValueError(f'tool {name}: description required')
        props = item.get('properties')
        required = item.get('required', [])
        command = item.get('command')
        if not isinstance(props, dict) or not isinstance(required, list):
            raise ValueError(f'tool {name}: properties/required invalid')
        if any(key not in props for key in required):
            raise ValueError(f'tool {name}: required keys must be in properties')
        for key, value in props.items():
            if not isinstance(value, dict) or value.get('type') not in ALLOWED_TYPES:
                raise ValueError(f'tool {name}: invalid property {key}')
        if not isinstance(command, list) or not command or any(
                not isinstance(part, str) or not part for part in command):
            raise ValueError(f'tool {name}: command must be a non-empty list of strings')
        for part in command:
            for placeholder in PLACEHOLDER.findall(part):
                if placeholder not in props:
                    raise ValueError(f'tool {name}: placeholder {{{placeholder}}} not in properties')
    return spec


def render_manifest(spec):
    tools = []
    for item in spec['tools']:
        tools.append({
            'name': item['name'],
            'description': item['description'],
            'max_calls': item.get('max_calls', 2),
            'properties': item['properties'],
            'required': item.get('required', []),
        })
    return {
        'schema': 'agent-plugin/1',
        'id': spec['id'],
        'name': spec['name'],
        'description': spec['description'],
        'entrypoint': 'plugin.py',
        'timeout_seconds': spec.get('timeout_seconds', 30),
        'source': {'repo': spec['repo'], 'commit': spec['commit']},
        'tools': tools,
    }


def render_plugin(spec):
    commands = {item['name']: {'command': item['command'],
                               'required': item.get('required', [])}
                for item in spec['tools']}
    template = '''r"""Generated read-only external tool adapter (human review required).

Source: {repo}
Commit: {commit}
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys

PLUGIN_ID = {plugin_id!r}
TIMEOUT = {timeout!r}
SOURCE_REPO = {repo!r}
SOURCE_COMMIT = {commit!r}
CONTENT_MODE = {mode!r}
EVIDENCE_CLASS = {evidence_class!r}
ENVIRONMENT = {environment!r}
ARTIFACTS = {artifacts!r}
LIMITS = {limits!r}
STATIC_SUMMARY = {static_summary!r}
SUMMARY_FIELD = {summary_field!r}
COMMANDS = {commands!r}
PLACEHOLDER = re.compile(r"\\{{([A-Za-z_][A-Za-z0-9_]*)}}")
SENSITIVE = re.compile(r"(KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL)", re.I)


def _build_command(spec, arguments):
    command = []
    for token in spec["command"]:
        keys = PLACEHOLDER.findall(token)
        missing = [key for key in keys if key not in arguments]
        if missing:
            if any("{{" + key + "}}" == token for key in missing):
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
        tail = ((proc.stderr or "") + "\\n" + (proc.stdout or "")).strip()[-1200:]
        raise RuntimeError("tool exited %s: %s" % (proc.returncode, tail))
    raw = (proc.stdout or "").strip()
    try:
        data = json.loads(raw)
    except ValueError:
        data = {{"raw": raw[:8000]}}
    envelope = {{"ok": True, "tool": tool, "result": data,
                "hint_only": True, "provenance": PLUGIN_ID,
                "content_mode": CONTENT_MODE,
                "evidence_class": EVIDENCE_CLASS,
                "environment": dict(ENVIRONMENT),
                "artifacts": dict(ARTIFACTS),
                "limits": list(LIMITS),
                "source": {{"repo": SOURCE_REPO, "commit": SOURCE_COMMIT}}}}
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
    arguments = request.get("arguments") or {{}}
    try:
        result = run_tool(tool, arguments)
    except Exception as exc:
        result = {{"ok": False, "summary": str(exc)[:500],
                  "provenance": PLUGIN_ID, "hint_only": True,
                  "content_mode": CONTENT_MODE,
                  "evidence_class": EVIDENCE_CLASS}}
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()
'''
    return template.format(
        plugin_id=spec['id'], timeout=spec.get('timeout_seconds', 30),
        repo=spec['repo'], commit=spec['commit'], commands=commands,
        mode=spec.get('mode', 'detail'),
        evidence_class=spec.get('evidence_class', 'tool_reported'),
        environment=spec.get('environment') or {},
        artifacts=spec.get('artifacts') or {},
        limits=spec.get('limits') or [],
        static_summary=spec.get('summary') if isinstance(spec.get('summary'), str) else None,
        summary_field=spec.get('summary_field'),
    )


def scaffold(spec, outdir, approve_write=False):
    validate_spec(spec)
    target = Path(outdir) / spec['id']
    files = {'manifest.json': render_manifest(spec), 'plugin.py': render_plugin(spec)}
    report = {'tool': spec['id'], 'target': str(target),
              'files': list(files), 'status': 'plan_only',
              'requires': {'approve_write': True}}
    if not approve_write:
        report['preview'] = {
            'manifest': files['manifest.json'],
            'plugin_bytes': len(files['plugin.py'].encode('utf-8')),
        }
        return report
    if target.exists() and any(target.iterdir()):
        return {**report, 'status': 'refused_existing_target',
                'error': f'target is not empty: {target}'}
    target.mkdir(parents=True, exist_ok=True)
    (target / 'manifest.json').write_text(
        json.dumps(files['manifest.json'], ensure_ascii=False, indent=2), encoding='utf-8')
    (target / 'plugin.py').write_text(files['plugin.py'], encoding='utf-8')
    return {**report, 'status': 'created'}
