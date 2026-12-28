"""Firmware web-page clues for endpoint and request-parameter mapping.

Adapted from the MIT-licensed hhd-yry/fwmap pages analysis approach. This
module only reports page/action/field clues; it does not prove dispatch,
authentication, or reachability.
"""
from __future__ import annotations

import os
import re
from pathlib import Path

PAGE_EXT = {'.asp', '.htm', '.html', '.shtml', '.js', '.cgi', '.xml'}
MAX_FILE_BYTES = 512 * 1024
MAX_FILES = 800
_FORM = re.compile(r'<form\b[^>]*>', re.I)
_ACTION = re.compile(r'''action\s*=\s*["']([^"']+)["']''', re.I)
_INPUT = re.compile(r'''<(?:input|select|textarea|button)\b[^>]*?name\s*=\s*["']([^"']{1,80})["']''', re.I)
_GOFORM = re.compile(r'''["']?(/?goform/[A-Za-z0-9_.\-]+)''', re.I)
_CGI = re.compile(r'''["']([^"'\s]*?/(?:cgi-bin/)?[\w\-]+\.cgi)(?:\?([^"'\s]*))?["']''', re.I)
_QUERY_KEY = re.compile(r'([A-Za-z_][\w\-]{0,40})=')
_FORM_BLOCK = re.compile(r'<form\b([^>]*)>(.*?)</form>', re.I | re.S)
_FORM_INPUT = re.compile(
    r'<(?:input|select|textarea|button)\b[^>]*>', re.I)
_FORM_ATTR = re.compile(
    r'''([A-Za-z_:][-\w:.]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))''')
_SENSITIVE_FIELD = re.compile(
    r'(pass|pwd|token|csrf|session|auth|captcha|nonce|secret)', re.I)
_JS_SET_URL = re.compile(
    r'''setUrl\s*:\s*["']([^"']+)["']''', re.I)
_JS_SUBMIT_OBJECT = re.compile(
    r'''\b(?:subObj|submitData|subData|payload|params)\s*=\s*\{([^{}]*)\}''',
    re.S)
_JS_OBJECT_KEY = re.compile(
    r'''["']?([A-Za-z_$][\w$]{0,40})["']?\s*:''')
_JS_OBJECT_RESERVED = {
    "success", "error", "url", "type", "function", "var", "return", "if",
    "else", "new", "this",
}


def normalize_endpoint(value: str) -> str:
    value = str(value or '').strip().strip('"\'')
    value = value.split('?', 1)[0].split('#', 1)[0]
    while value.startswith(('./', '../')):
        value = value[2:] if value.startswith('./') else value[3:]
    if not value or value == '/':
        return ''
    return value if value.startswith('/') else '/' + value


def _params(text: str) -> list[str]:
    out = []
    for name in _INPUT.findall(text):
        if name.lower() not in {'submit', 'reset', 'button'} and name not in out:
            out.append(name)
    return out


def parse_page(text: str) -> list[dict]:
    """Extract static form actions and CGI query keys from one text file."""
    out, seen = [], set()

    def add(uri, params, kind):
        path = normalize_endpoint(uri)
        if not path or not (path.lower().startswith(('/goform/', '/cgi-bin/', '/cgi/'))
                            or path.lower().endswith('.cgi')):
            return
        key = (path, tuple(params))
        if key not in seen:
            seen.add(key)
            out.append({'endpoint': path, 'parameters': list(params), 'source_kind': kind})

    forms = list(_FORM.finditer(text))
    for index, match in enumerate(forms):
        action = _ACTION.search(match.group(0))
        if not action:
            continue
        end = text.lower().find('</form>', match.start())
        block = text[match.start():] if end < 0 else text[match.start():end]
        add(action.group(1), _params(block), 'html_form')

    if not out:
        for match in _GOFORM.finditer(text):
            add(match.group(1), _params(text), 'goform_string')

    for match in _CGI.finditer(text):
        raw, query = match.group(1), match.group(2) or ''
        uri = '/' + raw.split('/')[-1]
        keys = [key for key in _QUERY_KEY.findall(query) if key.lower() not in {'submit', 'action'}]
        add(uri, keys, 'cgi_query')
    return out


def locate_rootfs(binary: str | Path) -> Path | None:
    """Find a nearby unpacked web root without walking outside the firmware tree."""
    path = Path(binary).resolve()
    for parent in (path.parent, *path.parents):
        if any((parent / name).is_dir() for name in
               ('www', 'web', 'htdocs', 'usr/www', 'webroot_ro',
                'etc_ro/web', 'etc/web', 'var/web', 'usr/share/web')):
            return parent
    return None


def scan(rootfs: str | Path, max_files: int = MAX_FILES) -> list[dict]:
    """Read a bounded set of firmware web assets and preserve file provenance."""
    root = Path(rootfs).resolve()
    found, seen, count = [], set(), 0
    for base, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in {'proc', 'sys', 'dev', 'tmp'}]
        for filename in files:
            path = Path(base) / filename
            if path.suffix.lower() not in PAGE_EXT:
                continue
            try:
                if path.stat().st_size > MAX_FILE_BYTES:
                    continue
                text = path.read_text(encoding='utf-8', errors='replace')
            except OSError:
                continue
            for item in parse_page(text):
                key = (item['endpoint'], tuple(item['parameters']))
                if key not in seen:
                    seen.add(key)
                    found.append({**item, 'file': path.relative_to(root).as_posix()})
            count += 1
            if count >= max_files:
                return found
    return found


def _attrs(text: str) -> dict:
    out = {}
    for match in _FORM_ATTR.finditer(text):
        value = match.group(2)
        if value is None:
            value = match.group(3)
        if value is None:
            value = match.group(4)
        out[match.group(1).lower()] = value or ""
    return out


def scan_forms(rootfs: str | Path, max_files: int = MAX_FILES) -> list[dict]:
    """Extract form parameters and static hidden-field defaults for companions."""
    root = Path(rootfs).resolve()
    found, seen, count = [], set(), 0
    for base, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in {'proc', 'sys', 'dev', 'tmp'}]
        for filename in files:
            path = Path(base) / filename
            if path.suffix.lower() not in PAGE_EXT:
                continue
            try:
                if path.stat().st_size > MAX_FILE_BYTES:
                    continue
                text = path.read_text(encoding='utf-8', errors='replace')
            except OSError:
                continue
            for form in _FORM_BLOCK.finditer(text):
                form_attrs = _attrs(form.group(1))
                action = normalize_endpoint(form_attrs.get('action') or '')
                if not action:
                    continue
                params, defaults = [], {}
                for tag in _FORM_INPUT.findall(form.group(2)):
                    attrs = _attrs(tag)
                    name = attrs.get('name') or attrs.get('id')
                    if not name:
                        continue
                    if name not in params:
                        params.append(name)
                    if (attrs.get('type') or 'text').lower() != 'hidden':
                        continue
                    if _SENSITIVE_FIELD.search(name):
                        continue
                    value = attrs.get('value') or ''
                    if (not value or any(marker in value
                                         for marker in ('<%', '{{', '${'))):
                        continue
                    defaults[name] = value[:200]
                key = (action, tuple(params))
                if key in seen:
                    continue
                seen.add(key)
                found.append({
                    'endpoint': action,
                    'method': (form_attrs.get('method') or 'get').upper(),
                    'fields': params[:60],
                    'hidden_defaults': defaults,
                    'file': path.relative_to(root).as_posix(),
                })
            count += 1
            if count >= max_files:
                return found
    return found


def scan_js_request_schemas(rootfs: str | Path,
                            max_files: int = MAX_FILES) -> dict[str, list[str]]:
    """Extract endpoint -> submit-object field names from JS page models.

    A page-model declaration such as ``setUrl: "goform/saveParentControlInfo"``
    identifies the endpoint; object literals assigned to submit-like variables
    in the same file identify request fields.  This is static field evidence
    only; values and validation still need to be observed dynamically.
    """
    root = Path(rootfs).resolve()
    schemas: dict[str, list[str]] = {}
    count = 0
    for base, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in {'proc', 'sys', 'dev', 'tmp'}]
        for filename in files:
            path = Path(base) / filename
            if path.suffix.lower() != '.js':
                continue
            try:
                if path.stat().st_size > MAX_FILE_BYTES:
                    continue
                text = path.read_text(encoding='utf-8', errors='replace')
            except OSError:
                continue
            endpoints = [normalize_endpoint(value)
                         for value in _JS_SET_URL.findall(text)]
            endpoints = [endpoint for endpoint in endpoints if endpoint]
            if endpoints:
                fields = []
                for match in _JS_SUBMIT_OBJECT.finditer(text):
                    for key in _JS_OBJECT_KEY.findall(match.group(1)):
                        if (key in _JS_OBJECT_RESERVED
                                or not re.fullmatch(
                                    r'[A-Za-z_$][\w$]{0,40}', key)
                                or key in fields):
                            continue
                        fields.append(key)
                for endpoint in endpoints:
                    bucket = schemas.setdefault(endpoint, [])
                    for field in fields:
                        if field not in bucket:
                            bucket.append(field)
            count += 1
            if count >= max_files:
                return schemas
    return schemas


def parameter_hints(pages: list[dict], function: dict, chains: list[dict]) -> list[dict]:
    """Correlate page fields with a handler's observed source arguments as weak hints."""
    function_name = str(function.get('name') or '')
    function_address = str(function.get('address') or '')
    source_fields = set()
    for chain in chains:
        source = chain.get('source') or {}
        location = source.get('location') or {}
        if function_address and str(location.get('function_address', '')).lower() != function_address.lower():
            continue
        for argument in source.get('arguments') or []:
            for literal in re.findall(r'''["']([^"']{1,80})["']''', str(argument)):
                source_fields.add(literal)
    if not source_fields:
        return []

    hints = []
    for page in pages:
        fields_by_fold = {str(field).casefold(): str(field) for field in page.get('parameters') or []}
        overlap = [fields_by_fold[field.casefold()] for field in sorted(source_fields)
                   if field.casefold() in fields_by_fold]
        if not overlap:
            continue
        tail = page['endpoint'].rstrip('/').rsplit('/', 1)[-1].casefold()
        name_match = bool(function_name and (tail == function_name.casefold()
                          or tail.startswith(function_name.casefold())))
        hints.append({
            'endpoint': page['endpoint'], 'handler': function_name or None,
            'handler_address': function_address or None,
            'method': 'firmware_page_parameter_match',
            'mapping_status': 'candidate',
            'access_conditions_status': 'unverified',
            'evidence': {'page_file': page['file'], 'page_source_kind': page['source_kind'],
                         'matching_parameters': overlap, 'handler_name_match': name_match},
            'gaps': ['页面字段与伪代码取参相符，但页面 action 与处理函数的真实分发关系尚未验证',
                     '访问控制条件尚未核实'],
        })
    return hints
