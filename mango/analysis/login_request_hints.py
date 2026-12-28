"""Static login-request hints for JavaScript-driven authentication pages.

Many embedded web UIs put credentials in a JavaScript object and submit them
with ``$.ajax`` rather than a native ``<form action=...>``.  The page still
contains useful deterministic evidence: the submit URL, HTTP method, request
field names, DOM selectors, password transforms and page-declared default
values.  This module extracts that evidence without executing JavaScript.

The output is a list of request hypotheses.  It is not proof that a login will
succeed; an adapter must still execute the request and satisfy acceptance.
"""
from __future__ import annotations

import base64
import hashlib
import re
import urllib.parse
from pathlib import Path

_STATIC_SUFFIXES = (
    ".html", ".htm", ".asp", ".aspx", ".js", ".css", ".png", ".jpg",
    ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".map",
)
_LOGIN_WORD = re.compile(r"login|logon|signin|auth|session", re.I)
_INPUT_TAG = re.compile(r"<input\b[^>]*>", re.I)
_ATTR = re.compile(
    r'''([A-Za-z_:][-\w:.]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))''')
_SCRIPT_SRC = re.compile(
    r'''<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']''', re.I)
_ABS_LITERAL = re.compile(r'''["'](/[^"'\s]{1,200})["']''')
_FUNC_DEF = re.compile(
    r'''(?:this\.)?([A-Za-z_$][\w$]*)\s*=\s*function\s*\([^)]*\)\s*\{''')
_SELECTOR_VAL = re.compile(
    r'''\$\(\s*["']#([\w\-]+)["']\s*\)\s*\.val\s*\(\s*\)''')
_OBJECT_FIELD = re.compile(
    r'''([A-Za-z_$][\w$]*)\s*:\s*([^,\n}{]+)''')
_AJAX = re.compile(
    r'''\$\.ajax\s*\(\s*\{([\s\S]{0,2000}?)\}\s*\)''', re.I)
_METHOD = re.compile(r'''(?:type|method)\s*:\s*["'](POST|GET)["']''', re.I)
_ENDPOINT_VAR = re.compile(
    r'''(?:var\s+)?([A-Za-z_$][\w$]*)\s*=\s*["'](/[^"']+)["']''')
_TRANSFORMS = (
    ("hex_md5", "md5"), ("md5", "md5"),
    ("sha256", "sha256"), ("sha1", "sha1"),
    ("base64encode", "base64"), ("btoa", "base64"),
    ("encode64", "base64"), ("base64", "base64"),
    ("encodeURIComponent", "urlencode"),
)


def _static_value(value: str) -> bool:
    text = str(value or "").strip()
    if not text or len(text) > 200:
        return False
    if any(marker in text for marker in ("<%", "{{", "${", "undefined")):
        return False
    return True


def _attrs(tag: str) -> dict:
    out = {}
    for match in _ATTR.finditer(tag):
        value = match.group(2)
        if value is None:
            value = match.group(3)
        if value is None:
            value = match.group(4)
        out[match.group(1).lower()] = value or ""
    return out


def _text(path: Path, limit: int = 262144) -> str:
    try:
        return path.read_bytes()[:limit].decode("utf-8", "ignore")
    except OSError:
        return ""


def _brace_body(text: str, open_index: int) -> str:
    depth = 0
    for index in range(open_index, len(text)):
        char = text[index]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return text[open_index + 1:index]
    return ""


def _function_body(text: str, name: str) -> str:
    match = re.search(
        r'''(?:this\.)?%s\s*=\s*function\s*\([^)]*\)\s*\{''' % re.escape(name),
        text)
    if not match:
        return ""
    return _brace_body(text, match.end() - 1)


def _selector_for(rhs: str, text: str) -> str:
    match = _SELECTOR_VAL.search(rhs)
    if match:
        return "#" + match.group(1)
    for called in re.findall(r'''(?:this\.)?([A-Za-z_$][\w$]*)\s*\(\s*\)''', rhs):
        body = _function_body(text, called)
        match = _SELECTOR_VAL.search(body)
        if match:
            return "#" + match.group(1)
    return ""


def _transform_for(rhs: str, text: str) -> str:
    probe = rhs
    for called in re.findall(r'''(?:this\.)?([A-Za-z_$][\w$]*)\s*\(\s*\)''', rhs):
        probe += " " + _function_body(text, called)
    low = probe.lower()
    for token, normalized in _TRANSFORMS:
        if token.lower() in low:
            return normalized
    return ""


def _login_endpoints(text: str) -> list[dict]:
    """Find absolute login-like submit paths, ignoring static assets."""
    out, seen = [], set()
    for lineno, line in enumerate(text.splitlines(), 1):
        for match in _ABS_LITERAL.finditer(line):
            raw = match.group(1)
            path = raw.split("?", 1)[0].split("#", 1)[0]
            low = path.lower()
            if not path.startswith("/") or path == "/":
                continue
            if not _LOGIN_WORD.search(low):
                continue
            if any(low.endswith(suffix) for suffix in _STATIC_SUFFIXES):
                continue
            if any(token in low for token in ("..", "(", ")", "%", " ")):
                continue
            if path in seen:
                continue
            seen.add(path)
            out.append({"endpoint": path, "line": lineno,
                        "evidence": line.strip()[:220]})
    return out


def _ajax_method(text: str, endpoints: list[dict]) -> str:
    blocks = list(_AJAX.finditer(text))
    for block in blocks:
        method = _METHOD.search(block.group(1))
        if method:
            body = block.group(1)
            direct = re.search(
                r'''url\s*:\s*["'](/[^"']+)["']''', body, re.I)
            variable = re.search(
                r'''url\s*:\s*([A-Za-z_$][\w$]*)''', body, re.I)
            variable_name = variable.group(1) if variable else ""
            if direct:
                for item in endpoints:
                    if item["endpoint"] == direct.group(1):
                        return method.group(1).upper()
            elif variable_name:
                for item in endpoints:
                    assignment = re.search(
                        r'''(?:var\s+)?%s\s*=\s*["']%s["']'''
                        % (re.escape(variable_name),
                           re.escape(item["endpoint"])), text)
                    if assignment:
                        return method.group(1).upper()
    if re.search(r'''(?:type|method)\s*:\s*["']POST["']''', text, re.I):
        return "POST"
    if re.search(r'''(?:type|method)\s*:\s*["']GET["']''', text, re.I):
        return "GET"
    return "POST"


def _submit_fields(text: str, defaults: dict) -> tuple[list[dict], list[str]]:
    body = _function_body(text, "getSubmitData")
    if not body:
        for name in ("getSubmit", "getSubmitData", "getFormData"):
            body = _function_body(text, name)
            if body:
                break
    if not body:
        return [], []
    blocks = re.findall(r"\{([^{}]*)\}", body)
    chosen = ""
    for block in blocks:
        pairs = _OBJECT_FIELD.findall(block)
        if len(pairs) < 1:
            continue
        keys = " ".join(key.lower() for key, _ in pairs)
        if any(word in keys for word in
               ("user", "pass", "pwd", "login", "account", "name")):
            chosen = block
            break
        if not chosen:
            chosen = block
    if not chosen:
        return [], []
    fields, evidence = [], []
    for line in chosen.splitlines():
        line = line.strip()
        if line and ":" in line:
            evidence.append(line[:220])
    for name, rhs in _OBJECT_FIELD.findall(chosen):
        low = name.lower()
        if low in {"success", "error", "url", "type"}:
            continue
        selector = _selector_for(rhs, text)
        transform = _transform_for(rhs, text)
        default = ""
        if selector.startswith("#"):
            default = defaults.get(selector[1:], "")
        if not default:
            default = defaults.get(name, "")
        if not default:
            if any(word in low for word in ("pass", "pwd")):
                default = next((value for key, value in defaults.items()
                                if any(word in key.lower()
                                       for word in ("pass", "pwd"))
                                and value), "")
            elif any(word in low for word in ("user", "account")):
                default = next((value for key, value in defaults.items()
                                if any(word in key.lower()
                                       for word in ("user", "account"))
                                and value), "")
        fields.append({"name": name, "selector": selector,
                       "transform": transform, "default": default})
    return fields, evidence


def resolve_login_fields(hint: dict) -> dict:
    """Turn a request hint's page defaults into concrete form values."""
    credentials = hint.get("credentials") or {}
    values = {}
    for field in hint.get("fields") or []:
        name = str(field.get("name") or "")
        if not name:
            continue
        value = str(field.get("default") or "")
        lower = name.lower()
        if not value and any(word in lower for word in ("user", "account")):
            value = str(credentials.get("username") or "")
        if not value and any(word in lower for word in ("pass", "pwd")):
            value = str(credentials.get("password") or "")
        if not value:
            return {}
        transform = str(field.get("transform") or "")
        if transform == "md5":
            value = hashlib.md5(value.encode("utf-8")).hexdigest()
        elif transform == "sha1":
            value = hashlib.sha1(value.encode("utf-8")).hexdigest()
        elif transform == "sha256":
            value = hashlib.sha256(value.encode("utf-8")).hexdigest()
        elif transform == "base64":
            value = base64.b64encode(value.encode("utf-8")).decode("ascii")
        elif transform == "urlencode":
            value = urllib.parse.quote_plus(value)
        values[name] = value
    return values


def build_login_body(hint: dict) -> str:
    values = resolve_login_fields(hint)
    if not values:
        return ""
    return urllib.parse.urlencode(values)


def _credentials_from_defaults(defaults: dict) -> dict:
    username, password = "", ""
    for key, value in defaults.items():
        if not value:
            continue
        low = key.lower()
        if not username and any(word in low for word in
                                ("username", "user_name", "user", "login",
                                 "account")):
            username = value
        if not password and any(word in low for word in
                                ("password", "passwd", "pass", "pwd")):
            password = value
    return {"username": username, "password": password} if username or password else {}


def extract_login_request_hints(root, candidates=None, *, max_pages: int = 8,
                                max_scripts: int = 12) -> list[dict]:
    """Extract JS-driven login submit hints from login pages and scripts."""
    root = Path(root)
    if candidates is None:
        candidates = [p.relative_to(root).as_posix() for p in root.rglob("*")
                      if p.is_file() and p.name.lower().startswith("login")
                      and p.suffix.lower() in (".asp", ".html", ".htm", ".php",
                                               ".cgi", ".js")]
    html_paths, js_paths = [], []
    for value in candidates or []:
        rel = str(value).replace("\\", "/").lstrip("/")
        path = root / rel
        if not path.is_file():
            continue
        if path.suffix.lower() == ".js":
            if rel not in js_paths:
                js_paths.append(rel)
        else:
            if rel not in html_paths:
                html_paths.append(rel)
            text = _text(path)
            for match in _SCRIPT_SRC.finditer(text):
                src = match.group(1).split("?", 1)[0].lstrip("./")
                if src.startswith(("http://", "https://", "//")):
                    continue
                base = (path.parent / src).resolve()
                try:
                    script_rel = base.relative_to(root.resolve()).as_posix()
                except ValueError:
                    continue
                if base.is_file() and script_rel not in js_paths:
                    js_paths.append(script_rel)
    html_paths = html_paths[:max_pages]
    js_paths = js_paths[:max_scripts]

    defaults = {}
    default_sources = []
    for rel in html_paths:
        text = _text(root / rel)
        for tag in _INPUT_TAG.findall(text):
            attrs = _attrs(tag)
            if (attrs.get("type") or "text").lower() != "hidden":
                continue
            value = attrs.get("value") or ""
            if not _static_value(value):
                continue
            for key in (attrs.get("id"), attrs.get("name")):
                if key and key not in defaults:
                    defaults[key] = value
                    default_sources.append(
                        f"{rel}: hidden {key}={value[:40]!r}")
    credentials = _credentials_from_defaults(defaults)
    hints, seen = [], set()
    for rel in js_paths:
        text = _text(root / rel)
        if not text:
            continue
        endpoints = _login_endpoints(text)
        if not endpoints:
            continue
        method = _ajax_method(text, endpoints)
        fields, field_evidence = _submit_fields(text, defaults)
        if not fields and len(endpoints) > 1:
            # Prefer an endpoint whose name names an auth action over a
            # login-state check when the submit fields are unavailable.
            endpoints.sort(key=lambda item: (
                "auth" not in item["endpoint"].lower()
                and "login" not in item["endpoint"].lower(),
                item["line"]))
        for item in endpoints[:3]:
            endpoint = item["endpoint"]
            key = (endpoint, method,
                   tuple((field.get("name"), field.get("selector"),
                          field.get("transform"), field.get("default"))
                         for field in fields))
            if key in seen:
                continue
            seen.add(key)
            evidence = [f"{rel}:{item['line']}: {item['evidence']}"]
            evidence.extend(field_evidence[:8])
            if default_sources:
                evidence.extend(default_sources[:6])
            hint = {
                "path": rel,
                "endpoint": endpoint,
                "method": method,
                "fields": fields,
                "credentials": dict(credentials),
                "evidence": evidence[:14],
                "source_files": [rel] + [
                    path for path in html_paths if path not in [rel]][:4],
                "note": ("static JS/HTML login-request observation; "
                         "page defaults are candidates, not guaranteed credentials"),
            }
            body = build_login_body(hint)
            if body:
                hint["suggested_body"] = body
            hints.append(hint)
            if len(hints) >= max_pages:
                return hints
    return hints


__all__ = ["extract_login_request_hints", "resolve_login_fields",
           "build_login_body"]
