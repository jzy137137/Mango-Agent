"""Deterministic source classification for chain extraction.

fwmap separates request parameters from configuration and refuses to confirm a
chain whose source it cannot classify. Our chain extractor previously marked
every unknown helper as ``external_wrapper_unresolved`` and still kept the
chain, which is where many false positives came from.

This module answers one question per source API, without a model:

- ``request_api``    known HTTP/form parameter API (websGetVar, cgiFormString...)
- ``request_getter`` unknown helper that reads the request object and looks a
                     field name up in it (Tenda's sub_2BA8C pattern)
- ``request_getter`` (induced) unknown helper called from many places with
                     different field-name strings (fwmap's InduceSources)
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
INDUCED_FIELD = re.compile(r"^[A-Za-z0-9_./\-]{2,32}$")
# Stripped Broadcom/Tenda-style request getters look up a field name in a
# global hash table instead of dereferencing an obvious request object:
#   if (!dword_753D0) return 0;
#   hsearch_r(...); if (entry) return *(_DWORD *)(entry + 4);
# IDA often drops the caller-supplied field-name argument for these helpers,
# so recognize the lookup shape itself as a weak getter signal.
HASH_LOOKUP = re.compile(r"\b(?:hsearch_r|hsearch)\s*\(")
HASH_VALUE_RETURN = re.compile(
    r"return\s+\*\([^)]*\)\s*\([^;]*\+\s*(?:0x)?4\s*\)")
GLOBAL_TABLE_REF = re.compile(r"\b(?:dword|byte|off|PTR|unk)_[A-Za-z0-9_]+\b")
MIN_CALLS = 5
MIN_DISTINCT = 3
MAX_CALLERS = 48
INDUCTION_DECOMPILE_BUDGET = 240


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


def _address(ida, name):
    cache = getattr(ida, "_source_address_cache", None)
    if cache is None:
        cache = {}
        ida._source_address_cache = cache
    if name in cache:
        return cache[name]
    try:
        function = ida.execute("function_by_name", {"name": name})
    except Exception:
        function = None
    address = function.get("address") if isinstance(function, dict) else function
    cache[name] = address
    return address


def _xrefs(ida, address):
    cache = getattr(ida, "_source_xref_cache", None)
    if cache is None:
        cache = {}
        ida._source_xref_cache = cache
    if address in cache:
        return cache[address]
    try:
        refs = ida.execute("xrefs", {"address": address}) or []
    except Exception:
        refs = []
    if not isinstance(refs, list):
        refs = []
    cache[address] = refs
    return refs


def _caller_code(ida, address, budget):
    cache = getattr(ida, "_source_caller_code_cache", None)
    if cache is None:
        cache = {}
        ida._source_caller_code_cache = cache
    if address in cache:
        return cache[address]
    if budget[0] <= 0:
        return ""
    budget[0] -= 1
    try:
        code = ida.execute("decompile", {"address": address})
    except Exception:
        code = ""
    text = code if isinstance(code, str) else str(code or "")
    cache[address] = text
    return text


def _call_strings(code, name):
    """String literals passed to ``name(...)`` in one pseudocode body."""
    pattern = re.compile(rf"\b{re.escape(name)}\s*\(")
    for match in pattern.finditer(code):
        depth, index = 1, match.end()
        while index < len(code) and depth:
            char = code[index]
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
            index += 1
        yield re.findall(r'"([^"\\]{1,96})"', code[match.end():index - 1])


def induce_source(ida, name, min_calls=MIN_CALLS, min_distinct=MIN_DISTINCT):
    """fwmap's InduceSources: a function called from many sites with many
    different field-name strings is a request-parameter getter.

    The whole-program loop fwmap does in Ghidra is done lazily here for the
    functions our chains actually ask about, with a decompile budget so a large
    binary cannot hang the IDA connection.
    """
    cache = getattr(ida, "_source_induced_cache", None)
    if cache is None:
        cache = {}
        ida._source_induced_cache = cache
    if name in cache:
        return cache[name]
    result = False
    address = _address(ida, name)
    if address:
        call_refs = [ref for ref in _xrefs(ida, address)
                     if isinstance(ref, dict) and ref.get("type") == "code"]
        if len(call_refs) >= min_calls:
            budget = getattr(ida, "_source_induction_budget", None)
            if budget is None:
                budget = [INDUCTION_DECOMPILE_BUDGET]
                ida._source_induction_budget = budget
            strings = set()
            for ref in call_refs[:MAX_CALLERS]:
                caller = ref.get("function") or {}
                caller_address = caller.get("address")
                if not caller_address:
                    continue
                code = _caller_code(ida, caller_address, budget)
                if not code:
                    continue
                for literals in _call_strings(code, name):
                    strings.update(value for value in literals if INDUCED_FIELD.match(value))
                if len(strings) >= min_distinct:
                    break
            result = len(strings) >= min_distinct
    cache[name] = result
    return result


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
    if code:
        if any(re.search(rf"\b{re.escape(api)}\s*\(", code) for api in CONFIG_APIS):
            return "config_api"
        if REQUEST_OBJECT.search(code) and NAME_PARAMETER.search(code):
            return "request_getter"
        if (HASH_LOOKUP.search(code) and HASH_VALUE_RETURN.search(code)
                and GLOBAL_TABLE_REF.search(code)):
            return "request_getter"
    if any(FIELD_NAME.match(value) for value in _string_arguments(args)):
        return "request_getter"
    if induce_source(ida, name):
        return "request_getter"
    return "unknown"
