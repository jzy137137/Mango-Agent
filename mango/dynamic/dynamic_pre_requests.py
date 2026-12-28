"""Configuration-driven pre-request steps for stateful dynamic tests.

Some firmware bugs need a configuration write before the triggering request
(for example ``setcfm`` sets ``wans.flag=2`` and then a parent handler reaches
the vulnerable helper).  This module loads a small JSON sequence and renders
its steps for each dynamically generated payload request.

Schema: ``mango-dynamic-pre-request/1``::

    {
      "schema": "mango-dynamic-pre-request/1",
      "name": "...",
      "description": "...",
      "steps": [
        {"method": "POST", "path": "/goform/setcfm",
         "fields": {"save": "1", "name0": "{{source_param}}", "value0": "{{value}}"}}
      ]
    }

The template variables are ``{{value}}``, ``{{source_param}}``,
``{{function}}``, ``{{endpoint}}`` and ``{{param}}``.  A string field is
substituted with the raw value; ``{{value_q}}`` gives a URL-encoded value.
"""
from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import quote_plus, urlencode

SCHEMA = "mango-dynamic-pre-request/1"
METHODS = {"GET", "POST"}
MAX_STEPS = 20


class PreRequestError(ValueError):
    """Invalid or unsafe pre-request sequence."""


def _headers(value):
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise PreRequestError("pre-request headers must be an object")
    out = {}
    for key, text in value.items():
        key, text = str(key), str(text)
        if not key or any(c in key for c in "\r\n") or any(c in text for c in "\r\n"):
            raise PreRequestError("invalid pre-request header")
        out[key] = text
    return out


def validate(document):
    if not isinstance(document, dict):
        raise PreRequestError("pre-request document must be a JSON object")
    if document.get("schema") not in (None, SCHEMA):
        raise PreRequestError(f"unsupported pre-request schema: {document.get('schema')!r}")
    scope = str(document.get("scope") or "per_request").lower()
    if scope not in ("per_request", "chain"):
        raise PreRequestError(
            f"unsupported pre-request scope: {document.get('scope')!r}")
    steps = document.get("steps")
    if not isinstance(steps, list) or not steps or len(steps) > MAX_STEPS:
        raise PreRequestError(f"pre-request steps must be a non-empty list (max {MAX_STEPS})")
    normalized = []
    for index, step in enumerate(steps):
        label = f"pre-request step[{index}]"
        if not isinstance(step, dict):
            raise PreRequestError(f"{label}: must be an object")
        method = str(step.get("method") or "POST").upper()
        if method not in METHODS:
            raise PreRequestError(f"{label}: method must be GET or POST")
        path = step.get("path")
        if not isinstance(path, str) or not path.startswith("/"):
            raise PreRequestError(f"{label}: path must start with /")
        fields = step.get("fields")
        body = step.get("body")
        if fields is not None and body is not None:
            raise PreRequestError(f"{label}: use fields or body, not both")
        if fields is not None:
            if not isinstance(fields, dict) or not fields:
                raise PreRequestError(f"{label}: fields must be a non-empty object")
            if any(not isinstance(k, str) or not k for k in fields):
                raise PreRequestError(f"{label}: invalid field name")
            fields = {str(k): str(v) for k, v in fields.items()}
        if body is not None and not isinstance(body, str):
            raise PreRequestError(f"{label}: body must be a string")
        normalized.append({
            "method": method, "path": path, "fields": fields, "body": body,
            "headers": _headers(step.get("headers")),
            "dhmapi_without_login": str(
                step.get("dhmapi_without_login") or ""),
            "note": str(step.get("note") or ""),
        })
    return {"schema": SCHEMA,
            "name": str(document.get("name") or "pre-request-sequence"),
            "description": str(document.get("description") or ""),
            "scope": scope,
            "steps": normalized}


def load_file(path):
    path = Path(path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise PreRequestError(f"pre-request file not found: {path}") from exc
    except json.JSONDecodeError as exc:
        raise PreRequestError(f"invalid pre-request JSON {path}: {exc}") from exc
    return validate(data)


def _substitute(text, context):
    result = str(text)
    for key, value in context.items():
        result = result.replace("{{" + key + "}}", str(value))
    if "value" in context:
        result = result.replace("{{value_q}}", quote_plus(str(context["value"])))
    return result


def build_requests(sequence, request, *, host, port):
    """Render a validated sequence for one generated dynamic request."""
    if not isinstance(sequence, dict) or not sequence.get("steps"):
        raise PreRequestError("pre-request sequence has no steps")
    context = {
        "value": request.get("value") or "",
        "source_param": request.get("param") or "",
        "function": request.get("function") or "",
        "endpoint": request.get("path") or "",
        "param": request.get("param") or "",
    }
    out = []
    for step in sequence["steps"]:
        path = _substitute(step["path"], context)
        if not path.startswith("/"):
            raise PreRequestError("pre-request path must start with /")
        body = step.get("body")
        if step.get("fields") is not None:
            fields = {key: _substitute(value, context)
                      for key, value in step["fields"].items()}
            body = urlencode(fields)
        elif body is not None:
            body = _substitute(body, context)
        headers = {key: _substitute(value, context)
                   for key, value in (step.get("headers") or {}).items()}
        if step.get("dhmapi_without_login"):
            try:
                from mango.dynamic.m60_dhmapi import without_login_auth
                headers["API-AUTH"] = without_login_auth(
                    str(step["dhmapi_without_login"]))
            except Exception:                                # noqa: BLE001
                pass
        if body is not None:
            if not any(k.lower() == "content-type" for k in headers):
                headers["Content-Type"] = "application/x-www-form-urlencoded"
        headers.setdefault("Host", f"{host}:{port}")
        headers.setdefault("Connection", "close")
        if body is not None:
            # Content-Length is always computed from the rendered body.
            headers = {k: v for k, v in headers.items() if k.lower() != "content-length"}
            headers["Content-Length"] = str(len(body.encode("utf-8")))
        out.append({"function": request.get("function") or "",
                    "sink": request.get("sink"),
                    "sink_category": request.get("sink_category"),
                    "param": request.get("param") or "",
                    "value": request.get("value") or "",
                    "path": path, "method": step["method"],
                    "host": host, "port": port, "headers": headers,
                    "body": body or "", "channel": "pre-request",
                    "desc": step.get("note") or "pre-request: " + path})
    return out
