"""Rule-based detection of unbounded byte-copy helper loops.

Motivation (formQuickIndex): the handler reads a request field and passes it to
`FUN_0004f87c(src, stack_buf)`, whose decompiled code is an unbounded
`for (; *src != 0; src++) *dst++ = *src;` loop.  statement_taint only recognizes
named sinks (strcpy/sprintf/...), so it returns zero chains for this real copy
loop.  This module adds a conservative rule chain when:

  - the handler passes a request-derived variable (from classify_source
    request_getter/request_api or a known request API) into a helper;
  - the helper's decompiled body contains a NUL-terminated byte-copy loop with
    no length bound (for (; *x != '\\0'; x = x + 1) { *y = *x; y = y + 1; });
  - another call argument is a stack buffer / local destination.

No truth labels, no target names: generic pattern only.  The chain is marked
chain_engine='helper_copy_rule', sink.api='unbounded_copy' and source.kind
'external_input_candidate', so the existing strict supported guard can treat
it like any other request->sink chain.
"""
from __future__ import annotations

import re

import flow_analysis
import source_catalog

CALL_RE = re.compile(r'\b([A-Za-z_]\w*)\s*\(')
ASSIGN_CALL = re.compile(
    r'^\s*(?:[A-Za-z_]\w*\s+)?\*?\s*([A-Za-z_]\w*)\s*=\s*(?:\([^;=]*\)\s*)?'
    r'([A-Za-z_]\w*)\s*\((.+)\)\s*;?\s*$', re.S)
BUF_RE = re.compile(r'(?:auStack|acStack|aStack|local_|stack|buf|s\d*\b|v\d+\b)')
UNBOUNDED_LOOP = re.compile(
    r"for\s*\(\s*;\s*\*\s*([A-Za-z_]\w*)\s*!=\s*'\\0'\s*;\s*\1\s*=\s*\1\s*\+\s*1\s*\)")


def _calls(code):
    """Yield (name, args_text) for calls in a statement/expression (balanced parens)."""
    for m in CALL_RE.finditer(code or ''):
        name = m.group(1)
        if name in {'if', 'for', 'while', 'switch', 'return', 'sizeof'}:
            continue
        depth, i = 1, m.end()
        while i < len(code or '') and depth:
            c = code[i]
            if c == '(':
                depth += 1
            elif c == ')':
                depth -= 1
            i += 1
        if depth == 0:
            yield name, code[m.end():i - 1]


def _split_args(text):
    try:
        return flow_analysis.split_args(text)
    except Exception:  # noqa: BLE001
        return [x.strip() for x in str(text or '').split(',')]


def _is_unbounded_copy_helper(code):
    """Conservative pattern: NUL-terminated char loop, no length condition."""
    text = str(code or '')
    m = UNBOUNDED_LOOP.search(text)
    if not m:
        return False
    srcv = re.escape(m.group(1))
    # The loop must write *out = *src and advance the destination.
    body = text[m.end():]
    if not re.search(r'\*\s*[A-Za-z_]\w*\s*=\s*\*\s*' + srcv + r'\b', body):
        return False
    if not re.search(r'[A-Za-z_]\w*\s*=\s*[A-Za-z_]\w*\s*\+\s*1', body):
        return False
    # Reject loops with an explicit numeric/strlen bound before the source check.
    if re.search(r'strlen\s*\(|strnlen\s*\(|\bsizeof\b', text):
        return False
    return True


def _source_assignments(rows, ida):
    """Map handler variable -> {api, param, index, code} for request-derived calls."""
    out = {}
    for row in rows:
        code = row.get('code') or ''
        m = ASSIGN_CALL.match(code)
        if not m:
            continue
        var, api, args_text = m.group(1), m.group(2), m.group(3)
        if api in source_catalog.REQUEST_APIS:
            source_param = (source_catalog._string_arguments([args_text]) or [''])[0]
            out[var] = {'api': api, 'source_param': source_param,
                        'index': row.get('index'), 'code': code}
            continue
        try:
            cls = source_catalog.classify(ida, api)
        except Exception:  # noqa: BLE001
            cls = 'unknown'
        if cls in {'request_getter', 'request_api'}:
            source_param = (source_catalog._string_arguments([args_text]) or [''])[0]
            out[var] = {'api': api, 'source_param': source_param,
                        'index': row.get('index'), 'code': code}
    return out


def analyze(ida, address):
    """Return rule chains for unbounded request->stack-copy helpers; [] if none."""
    try:
        body = ida.execute('decompile', {'address': address})
    except Exception:  # noqa: BLE001
        return []
    code = body if isinstance(body, str) else str(body or '')
    if not code:
        return []
    try:
        _, rows = flow_analysis.statements(code)
    except Exception:  # noqa: BLE001
        return []
    sources = _source_assignments(rows, ida)
    if not sources:
        return []
    out = []
    seen = set()
    for row in rows:
        stmt = row.get('code') or ''
        for callee, args_text in _calls(stmt):
            if not re.match(r'^(?:FUN|sub)_[0-9A-Fa-f]+$', callee, re.I):
                continue
            args = _split_args(args_text)
            source_idx = None
            source_var = None
            for idx, arg in enumerate(args):
                for var in sources:
                    if re.search(r'\b' + re.escape(var) + r'\b', arg):
                        source_idx, source_var = idx, var
                        break
                if source_var:
                    break
            if not source_var:
                continue
            dest_idx = None
            for i, arg in enumerate(args):
                if i == source_idx:
                    continue
                if BUF_RE.search(arg) and not re.search(r'\b' + re.escape(source_var) + r'\b', arg):
                    dest_idx = i
                    break
            if dest_idx is None:
                continue
            try:
                fn = ida.execute('function_by_name', {'name': callee})
                addr = fn.get('address') if isinstance(fn, dict) else fn
                helper_code = ida.execute('decompile', {'address': addr}) if addr else ''
            except Exception:  # noqa: BLE001
                continue
            helper_code = helper_code if isinstance(helper_code, str) else str(helper_code or '')
            if not _is_unbounded_copy_helper(helper_code):
                continue
            s = sources[source_var]
            key = (addr, dest_idx)
            if key in seen:
                continue
            seen.add(key)
            out.append({
                'source': {'api': s['api'], 'kind': 'external_input_candidate',
                           'source_param': s.get('source_param') or '',
                           'index': row.get('index'), 'code': '', 'weak': True},
                'sink': {'api': 'unbounded_copy', 'helper': callee,
                         'via': args[dest_idx].strip(), 'arguments': args,
                         'argument_index': dest_idx, 'index': row.get('index'),
                         'sink_category': 'bof', 'code': stmt,
                         'wrapper': None, 'induced_sink': False, 'deep_verified': True},
                'induced_source': False, 'numeric_narrowed': False,
                'taint_killed': False, 'bounded_source': None,
                'sink_verified': True,
                'propagation': [{'via': source_var}, {'via': args[dest_idx].strip()}],
                'guard': None,
                'memory_write': {'destination': {'name': args[dest_idx].strip()}},
                'chain_engine': 'helper_copy_rule', 'outer_parameter_index': None,
                'validated': None,
                'rule_note': 'unbounded NUL-terminated byte-copy helper loop; no length bound',
            })
    return out
