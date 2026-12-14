"""Deterministic source classification for chain extraction.

fwmap separates request parameters from configuration and refuses to confirm a
chain whose source it cannot classify. Our chain extractor previously marked
every unknown helper as ``external_wrapper_unresolved`` and still kept the
chain, which is where many false positives came from.

This module answers one question per source API, without a model:

- ``request_api``    known HTTP/form parameter API (websGetVar, cgiFormString...)
- ``request_getter`` unknown helper that reads the request object and looks a
                     field name up in it (Tenda's sub_2BA8C pattern)
- ``config_api``     known NVRAM/config API
- ``unknown``        everything else
"""
from __future__ import annotations

import re

REQUEST_APIS = {
    "websGetVar", "webGetVar", "websGetVarN", "webGetVarString", "web_get_para",
    "web_get_param", "tpi_web_get_param", "get_web_param", "GetUrlValue",
    "cgiFormString", "cgiFormStringNoNewlines", "get_cgi", "get_cgi_var",
    "httpGetEnv", "getEnvToInt", "httpGetEnvInt", "json_object_get_string",
    "json_string_value", "FCGI_getParam", "recv", "recvfrom", "fgets",
}
CONFIG_APIS = {
    "nginx_get", "nvram_get", "nvram_safe_get", "acosNvramConfig_get",
    "apmib_get", "GetValue", "cfm_get", "read_nvram", "uci_get",
}
REQUEST_OBJECT = re.compile(r"\ba1\s*\+\s*(?:0x[0-9a-fA-F]+|\d+)")
NAME_PARAMETER = re.compile(r"\(\s*(?:const\s+)?char\s*\*\s*\)\s*a2\b")
FIELD_NAME = re.compile(r"^[A-Za-z_][\w.\-]{1,48}$")


def _code(ida, name):
    cache = getattr(ida, "_source_code_cache", None)
    if cache is None:
        cache = {}
        ida._source_code_cache = cache
    if name in cache:
        return cache[name]
    text = ""
    try:
        function = ida.execute("function_by_name", {"name": name})
        address = function.get("address") if isinstance(function, dict) else function
        if address:
            body = ida.execute("decompile", {"address": address})
            text = body if isinstance(body, str) else str(body or "")
    except Exception:
        text = ""
    cache[name] = text
    return text


def _string_arguments(args):
    found = []
    for argument in args or []:
        found.extend(re.findall(r'"([^"\\]{1,96})"', str(argument)))
    return found


def classify(ida, name, args=None):
    """Classify a called function as a source, without guessing.

    ``args`` matters for the induced rule fwmap uses: an unknown helper called
    with a field-name literal is treated as a request getter (weak evidence).
    """
    if not name:
        return "unknown"
    if name in REQUEST_APIS:
        return "request_api"
    if name in CONFIG_APIS:
        return "config_api"
    if not re.match(r"^(?:sub|FUN)_", name, re.I):
        return "unknown"
    code = _code(ida, name)
    if not code:
        return "unknown"
    if any(re.search(rf"\b{re.escape(api)}\s*\(", code) for api in CONFIG_APIS):
        return "config_api"
    if REQUEST_OBJECT.search(code) and NAME_PARAMETER.search(code):
        return "request_getter"
    if any(FIELD_NAME.match(value) for value in _string_arguments(args)):
        return "request_getter"
    return "unknown"
