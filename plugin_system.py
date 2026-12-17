"""Manifest-based, bounded stdio plugins for the local analysis agent.

Plugins are explicitly installed under plugins/<id>/ and receive one JSON request
on stdin. They must return one JSON object on stdout. No shell is used.
"""
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PLUGIN_ROOT = ROOT / 'plugins'
PLUGIN_ID = re.compile(r'^[a-z][a-z0-9_-]{0,47}$')
TOOL_ID = re.compile(r'^[a-z][a-z0-9_]{0,47}$')
MAX_OUTPUT = 1_000_000


class PluginRegistry:
    def __init__(self, root=PLUGIN_ROOT):
        self.root = Path(root).resolve()
        self.plugins = {}
        self.tools = {}
        self.errors = []
        if not self.root.exists():
            return
        for manifest in sorted(self.root.glob('*/manifest.json')):
            try:
                self._load(manifest)
            except Exception as exc:
                self.errors.append({'manifest': str(manifest), 'error': str(exc)})

    def _load(self, manifest_path):
        folder = manifest_path.parent.resolve()
        manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
        pid = manifest.get('id')
        if manifest.get('schema') != 'agent-plugin/1' or not isinstance(pid, str) or not PLUGIN_ID.fullmatch(pid):
            raise ValueError('manifest requires schema agent-plugin/1 and a valid id')
        entrypoint = manifest.get('entrypoint')
        if not isinstance(entrypoint, str) or Path(entrypoint).is_absolute():
            raise ValueError('entrypoint must be a relative Python file')
        script = (folder / entrypoint).resolve()
        if folder not in script.parents or not script.is_file() or script.suffix.lower() != '.py':
            raise ValueError('entrypoint must be an existing .py file inside its plugin folder')
        timeout = manifest.get('timeout_seconds', 30)
        if type(timeout) is not int or not 1 <= timeout <= 3600:
            raise ValueError('timeout_seconds must be an integer in 1..3600')
        tool_specs = manifest.get('tools')
        if not isinstance(tool_specs, list) or not tool_specs:
            raise ValueError('manifest requires a nonempty tools list')
        plugin = {'id': pid, 'name': str(manifest.get('name', pid)),
                  'description': str(manifest.get('description', '')),
                  'script': script, 'timeout': timeout, 'tools': {}}
        if pid in self.plugins:
            raise ValueError('duplicate plugin id')
        for item in tool_specs:
            name = item.get('name') if isinstance(item, dict) else None
            props = item.get('properties') if isinstance(item, dict) else None
            required = item.get('required', []) if isinstance(item, dict) else None
            if not isinstance(name, str) or not TOOL_ID.fullmatch(name) or not isinstance(props, dict):
                raise ValueError('each tool requires a valid name and properties object')
            if not isinstance(required, list) or any(key not in props for key in required):
                raise ValueError(f'invalid required fields for {name}')
            max_calls = item.get('max_calls', 1)
            if type(max_calls) is not int or not 1 <= max_calls <= 100:
                raise ValueError(f'max_calls for {name} must be an integer in 1..100')
            for key, spec in props.items():
                if not isinstance(key, str) or not isinstance(spec, dict) or spec.get('type') not in {'string', 'integer', 'boolean', 'object', 'array'}:
                    raise ValueError(f'invalid property schema for {name}.{key}')
            full_name = f'plugin.{pid}.{name}'
            if full_name in self.tools:
                raise ValueError('duplicate plugin tool')
            tool = {'name': full_name, 'plugin_id': pid, 'tool_id': name,
                    'description': str(item.get('description', '')),
                    'properties': props, 'required': required, 'max_calls': max_calls}
            plugin['tools'][full_name] = tool
            self.tools[full_name] = (plugin, tool)
        self.plugins[pid] = plugin

    def describe(self):
        return [{'name': plugin['name'], 'description': plugin['description'],
                 'timeout_seconds': plugin['timeout'], 'tools': [
                     {'name': t['name'], 'description': t['description'],
                      'parameters': {'type': 'object', 'properties': t['properties'],
                                     'required': t['required']}}
                     for t in plugin['tools'].values()]}
                for plugin in self.plugins.values()]

    def execute(self, name, args):
        if name not in self.tools:
            raise ValueError('Unknown plugin tool')
        plugin, tool = self.tools[name]
        self._validate_args(tool, args)
        calls = plugin.setdefault('calls', {})
        if calls.get(name, 0) >= tool['max_calls']:
            raise ValueError(f'Plugin tool call budget exhausted: {name}')
        calls[name] = calls.get(name, 0) + 1
        request = {'protocol': 'agent-plugin/1', 'plugin': plugin['id'],
                   'tool': tool['tool_id'], 'arguments': args}
        try:
            proc = subprocess.run([sys.executable, '-X', 'utf8', str(plugin['script'])],
                                  input=json.dumps(request, ensure_ascii=False),
                                  capture_output=True, text=True, encoding='utf-8',
                                  timeout=plugin['timeout'], cwd=plugin['script'].parent,
                                  shell=False)
        except subprocess.TimeoutExpired:
            raise TimeoutError(f'Plugin {plugin["id"]} timed out after {plugin["timeout"]} seconds') from None
        if len(proc.stdout.encode('utf-8')) > MAX_OUTPUT or len(proc.stderr.encode('utf-8')) > MAX_OUTPUT:
            raise ValueError('Plugin output exceeded 1 MB limit')
        if proc.returncode:
            raise RuntimeError(f'Plugin {plugin["id"]} exited with code {proc.returncode}: {proc.stderr[-2000:]}')
        try:
            result = json.loads(proc.stdout)
        except json.JSONDecodeError:
            raise ValueError('Plugin stdout must contain exactly one JSON value') from None
        if not isinstance(result, dict):
            raise ValueError('Plugin result must be a JSON object')
        if result.get('ok') is False:
            detail = result.get('summary') or result.get('error') or 'plugin reported failure'
            raise RuntimeError(f'Plugin {plugin["id"]} tool {tool["tool_id"]} failed: {detail}')
        return {'plugin': plugin['id'], 'tool': tool['tool_id'], 'result': result}

    @staticmethod
    def _validate_args(tool, args):
        if not isinstance(args, dict) or set(args) - set(tool['properties']) or not set(tool['required']) <= set(args):
            raise ValueError(f'Invalid arguments for {tool["name"]}')
        for key, value in args.items():
            expected = tool['properties'][key]['type']
            valid = {'string': lambda x: isinstance(x, str),
                     'integer': lambda x: type(x) is int,
                     'boolean': lambda x: type(x) is bool,
                     'object': lambda x: isinstance(x, dict),
                     'array': lambda x: isinstance(x, list)}[expected](value)
            if not valid:
                raise ValueError(f'Invalid type for {tool["name"]}.{key}; expected {expected}')


def write_template(name, root=PLUGIN_ROOT):
    if not isinstance(name, str) or not PLUGIN_ID.fullmatch(name):
        raise ValueError('Plugin name must match [a-z][a-z0-9_-]{0,47}')
    folder = Path(root) / name
    folder.mkdir(parents=True, exist_ok=False)
    (folder / 'manifest.json').write_text(json.dumps({
        'schema': 'agent-plugin/1', 'id': name, 'name': name,
        'description': 'Describe this plugin.', 'entrypoint': 'plugin.py',
        'timeout_seconds': 30,
        'tools': [{'name': 'inspect', 'description': 'Describe the operation.', 'max_calls': 1,
                   'properties': {'query': {'type': 'string', 'description': 'Input query'}},
                   'required': ['query']}]
    }, ensure_ascii=False, indent=2), encoding='utf-8')
    (folder / 'plugin.py').write_text(
        'import json, sys\nrequest = json.load(sys.stdin)\n'
        '# Replace this example with your local tool adapter.\n'
        'print(json.dumps({"status": "not_implemented", "received": request["arguments"]}))\n',
        encoding='utf-8')
    return folder
