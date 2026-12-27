"""Read-only adapters that expose existing analysis modules to the agent.

These are not new analysis engines. They call the same statement/ctree/source/
entry modules that the study pipeline uses, so the model can actively query the
project's existing analysis capabilities instead of only low-level IDA methods.
Results are recorded by ``agent.record`` like any other tool, and they remain
evidence, never a final keep decision.
"""
from __future__ import annotations

import os
import re

import auth_catalog
import backward_slice
import ctree_taint
import endpoint_analysis
import entry_chain
import flow_analysis
import function_keep
import helper_copy_rule
import source_catalog
import statement_taint

# Static modules ported from main's mango.analysis / mango.rules (read-only).
try:
    from mango.analysis import action_param as main_action_param
    from mango.analysis import upload_flow as main_upload_flow
    from mango.analysis import auth_logic_rules as main_auth_logic
    from mango.analysis import statement_taint as main_statement_taint
    from mango.rules import function_keep as main_function_keep
except Exception:  # pragma: no cover - keeps old agent tools usable without mango
    main_action_param = main_upload_flow = main_auth_logic = None
    main_statement_taint = main_function_keep = None

# Evidence ordering for the model: memory-write/command sinks first, logging
# printf last.  A handler can accumulate dozens of debug-printf chains; the
# request packet has a char budget and truncates from the end, which previously
# hid the actual strcpy chain (e.g. AC20 formSetMacFilterCfg -> FUN_0046bc10).
SINK_PRIORITY = {
    'strcpy': 0, 'strcat': 0, 'doSystemCmd': 0, 'system': 0, 'popen': 0,
    'sprintf': 1, 'sscanf': 1, 'vsprintf': 1,
    'memcpy': 2, 'strncpy': 2, 'memmove': 2, 'snprintf': 2, 'strncat': 2,
    'printf': 9, 'fprintf': 9, 'websWrite': 9,
}


def _sink_priority(chain):
    sink = (chain or {}).get('sink') or {}
    return SINK_PRIORITY.get(str(sink.get('api') or ''), 5)


WEAK_SINKS = {'printf', 'fprintf', 'websWrite', 'sprintf', 'vsprintf', 'snprintf'}


def _only_weak_chains(rows):
    """True when depth-1 evidence has only logging/formatting chains."""
    return bool(rows) and all(
        str(((c or {}).get('sink') or {}).get('api') or '') in WEAK_SINKS for c in rows)


def _merge_chains(base, extra):
    seen = set()
    out = []
    for c in list(base or []) + list(extra or []):
        s = c.get('sink') or {}
        src = c.get('source') or {}
        key = (src.get('api'), s.get('api'), s.get('helper'), s.get('via'),
               src.get('source_param'), s.get('argument_index'))
        if key in seen:
            continue
        seen.add(key); out.append(c)
    return out

# Exact argument names are part of the tool protocol; the agent gate rejects
# unknown or missing arguments just like it does for IDA JSON-RPC tools.
TOOLS = {
    'firmware_profile': set(),
    'extract_chains': {'address'},
    'classify_source': {'name'},
    'entry_role': {'name'},
    'case_brief': {'address'},
    'config_write_path': {'key'},
    'static_rules': {'address'},
    'action_param_chains': {'address'},
    'upload_flow': {'address'},
    'auth_logic': {'address'},
    'candidate_queue': {'focus', 'offset', 'count'},
    'map_endpoints': {'address'},
    'auth_profile': {'address'},
    'flow_chains': {'address'},
    'backward_slices': {'address'},
}
CALL = re.compile(r'\b([A-Za-z_]\w*)\s*\(')
KNOWN_SOURCES = frozenset(source_catalog.REQUEST_APIS) | frozenset(source_catalog.CONFIG_APIS)
CONFIG_WRITE_APIS = ('SetValue', 'SetValueEx', 'SetIniFileValue', 'SetNvramValue',
                     'nvram_set', 'nvram_safe_set')


def _engine(ida):
    config = getattr(ida, 'config', None) or {}
    return str(config.get('chain_engine') or 'statement')


def _extract_chains(ida, args):
    requested = str(args['address'])
    address = requested
    try:
        function = ida.execute('function_at', {'address': requested})
    except Exception:
        function = None
    if isinstance(function, dict) and function.get('address'):
        address = str(function['address'])
    engine = _engine(ida)
    used_engine = engine
    if engine == 'statement':
        forced_depth = int(os.environ.get('MANGO_HELPER_DEPTH', '0') or 0)
        if forced_depth > 0:
            rows = statement_taint.analyze(ida, address, helper_depth=forced_depth)
            if forced_depth > 1:
                used_engine = 'statement+deep_helper'
        else:
            rows = statement_taint.analyze(ida, address)
            if not rows:
                # Deeper helper chain only as a fallback: keeps depth-1 results
                # for already-covered functions and avoids global noise while
                # recovering e.g. AC20 formSetMacFilterCfg -> ... -> FUN_0046bc10.
                rows = statement_taint.analyze(ida, address, helper_depth=4)
                if rows:
                    used_engine = 'statement+deep_helper'
            elif _only_weak_chains(rows) and os.environ.get('MANGO_WEAK_DEEP', '0') == '1':
                # Shallow evidence only has printf/sprintf logging chains (e.g.
                # AC20 fromSetWirelessRepeat -> weak sprintf; formSetMacFilterCfg
                # -> debug printf); deepen to expose the real strcpy chain.
                deep = statement_taint.analyze(ida, address, helper_depth=4)
                if deep:
                    rows = _merge_chains(rows, deep)
                    used_engine = 'statement+deep_helper'
        helper_rows = helper_copy_rule.analyze(ida, address)
        if helper_rows:
            rows = list(rows or []) + helper_rows
            used_engine = 'statement+helper_copy'
    elif engine in {'own_ctree', 'ctree'}:
        rows = ctree_taint.analyze(ida, address)
    elif engine == 'auto':
        forced_depth = int(os.environ.get('MANGO_HELPER_DEPTH', '0') or 0)
        if forced_depth > 0:
            rows = statement_taint.analyze(ida, address, helper_depth=forced_depth)
            if forced_depth > 1:
                used_engine = 'statement+deep_helper'
        else:
            rows = statement_taint.analyze(ida, address)
            if not rows:
                rows = statement_taint.analyze(ida, address, helper_depth=4)
                if rows:
                    used_engine = 'statement+deep_helper'
            elif _only_weak_chains(rows) and os.environ.get('MANGO_WEAK_DEEP', '0') == '1':
                deep = statement_taint.analyze(ida, address, helper_depth=4)
                if deep:
                    rows = _merge_chains(rows, deep)
                    used_engine = 'statement+deep_helper'
        helper_rows = helper_copy_rule.analyze(ida, address)
        if helper_rows:
            rows = list(rows or []) + helper_rows
            used_engine = 'statement+helper_copy'
        if not rows:
            # Evidence-gated fallback: only when statement has no chain, try
            # the may-flow engine (same source-to-sink chains used by study's
            # hybrid mode).  This keeps already resolved targets on their
            # baseline path and gives the agent a chance on no-chain targets.
            fallback = _flow_chains(ida, {'address': address})
            rows = fallback.get('chains') or []
            if rows:
                used_engine = 'flow_chains'
        else:
            used_engine = 'statement'
    else:
        raise ValueError(f'extract_chains does not support chain_engine={engine!r}')
    if not isinstance(rows, list):
        raise ValueError('analysis engine returned a non-list chain result')
    source_classes = _source_classes(ida, address, rows)
    rows = sorted(rows, key=_sink_priority)
    return {'tool': 'extract_chains', 'address': address,
            'requested_address': requested, 'engine': used_engine,
            'requested_engine': engine,
            'count': len(rows), 'chains': rows,
            'source_classes': source_classes}


def _source_classes(ida, address, chains):
    """Classify source helpers when the engine cannot name them itself."""
    names = set()
    for chain in chains:
        source = chain.get('source') if isinstance(chain, dict) else None
        api = source.get('api') if isinstance(source, dict) else None
        if api:
            names.add(str(api))
    if not names:
        try:
            body = ida.execute('decompile', {'address': address})
        except Exception:
            body = None
        code = body.get('code') if isinstance(body, dict) else body
        if not isinstance(code, str):
            code = str(code or '')
        names = set(CALL.findall(code)) & KNOWN_SOURCES
    result = {}
    for name in sorted(names)[:12]:
        try:
            result[name] = source_catalog.classify(ida, name)
        except Exception:
            continue
    return result


def _classify_source(ida, args):
    name = str(args['name'])
    return {'tool': 'classify_source', 'name': name,
            'classification': source_catalog.classify(ida, name)}


def _entry_role(ida, args):
    name = str(args['name'])
    return {'tool': 'entry_role', 'name': name,
            'role': entry_chain.role(ida, name, depth=1)}


def _candidate_queue(ida, args):
    """List callers of dangerous symbols, reusing batch discovery's sink sets."""
    import batch_analysis

    # Focus is usually supplied by the model; fall back to the task focus so a
    # missed optional argument does not turn a useful discovery call into noise.
    focus = str(args.get('focus') or getattr(ida, 'task_focus', None) or 'general')
    try:
        offset = int(args.get('offset', 0))
        count = int(args.get('count', 40))
    except (TypeError, ValueError):
        raise ValueError('offset and count must be integers') from None
    if offset < 0 or not 1 <= count <= 100:
        raise ValueError('offset must be >=0 and count must be 1..100')
    if focus == 'general':
        names = sorted({name for group in batch_analysis.SINKS.values() for name in group})
    elif focus in batch_analysis.SINKS:
        names = list(batch_analysis.SINKS[focus])
    else:
        raise ValueError('focus must be cmdi, overflow or general')

    candidates = {}
    resolved = {}
    for sink_name in names:
        try:
            sink = ida.execute('function_by_name', {'name': sink_name})
        except Exception:
            continue
        address = sink.get('address') if isinstance(sink, dict) else None
        if not address:
            continue
        try:
            refs = ida.execute('xrefs', {'address': address})
        except Exception:
            continue
        if not isinstance(refs, list):
            continue
        for ref in refs:
            function = ref.get('function') if isinstance(ref, dict) else None
            if not isinstance(function, dict) or not function.get('address'):
                continue
            raw = str(function['address'])
            name = str(function.get('name') or '')
            cache_key = name or raw
            if cache_key not in resolved:
                start = None
                if name:
                    try:
                        found = ida.execute('function_by_name', {'name': name})
                        if isinstance(found, dict):
                            start = found.get('address')
                    except Exception:
                        start = None
                if not start:
                    try:
                        found = ida.execute('function_at', {'address': raw})
                        if isinstance(found, dict):
                            start = found.get('address')
                    except Exception:
                        start = None
                resolved[cache_key] = str(start or raw)
            key = resolved[cache_key]
            row = candidates.setdefault(key, {
                'address': key,
                'name': name,
                'sinks': [],
            })
            if sink_name not in row['sinks']:
                row['sinks'].append(sink_name)
    rows = sorted(candidates.values(), key=lambda item: int(item['address'], 16))
    page = rows[offset:offset + count]
    return {'tool': 'candidate_queue', 'focus': focus,
            'offset': offset, 'count': len(rows),
            'returned': len(page),
            'next_offset': offset + len(page) if offset + len(page) < len(rows) else None,
            'candidates': page}


def _function_body(ida, address):
    body = ida.execute('decompile', {'address': address})
    code = body.get('code') if isinstance(body, dict) else body
    if not isinstance(code, str) or not code:
        raise ValueError('decompile did not return a function body')
    name = str(address)
    try:
        function = ida.execute('function_at', {'address': address})
        if isinstance(function, dict) and function.get('name'):
            name = str(function['name'])
    except Exception:
        pass
    return {'address': str(address), 'name': name, 'code': code,
            'evidence_id': str(address)}


def _resolve_symbol(ida, name):
    target = ida.execute('function_by_name', {'name': name})
    if not isinstance(target, dict) or not target.get('address'):
        return None
    return {'address': str(target['address']), 'name': str(target.get('name') or name)}


def _map_endpoints(ida, args):
    function = _function_body(ida, args['address'])
    rows = endpoint_analysis.extract(
        function, lambda name: _resolve_symbol(ida, name))
    return {'tool': 'map_endpoints', 'address': function['address'],
            'count': len(rows), 'endpoints': rows[:50]}


def _auth_profile(ida, args):
    function = _function_body(ida, args['address'])
    return {'tool': 'auth_profile', 'address': function['address'],
            'auth': auth_catalog.find(function['code'])}


def _backward_slices(ida, args):
    function = _function_body(ida, args['address'])
    rows = backward_slice.slice_function(function['code'])
    if not isinstance(rows, list):
        raise ValueError('backward_slice returned a non-list result')
    return {'tool': 'backward_slices', 'address': function['address'],
            'count': len(rows), 'slices': rows[:20]}


def _case_brief(ida, args):
    """Compact deterministic evidence brief for the A+ one-shot verifier.

    Returns the candidate role, top chains (strong sinks first), sink/via
    details, and a few decompile snippet lines (sink line first, then target
    array declarations for capacity).  No LLM is involved.
    """
    from_case = _function_body(ida, args['address'])
    address = from_case['address']
    name = from_case['name']
    ch = _extract_chains(ida, {'address': address})
    chains = ch.get('chains') or []
    role = ((_entry_role(ida, {'name': name}) or {}).get('role') or {})
    top = []
    for c in sorted(chains, key=_sink_priority)[:4]:
        src = c.get('source') or {}
        sink = c.get('sink') or {}
        row = {
            'source': src.get('api'), 'source_kind': src.get('kind'),
            'source_param': src.get('source_param') or src.get('param'),
            'sink': sink.get('api'), 'sink_helper': sink.get('helper'),
            'via': sink.get('via'), 'sink_category': sink.get('sink_category'),
        }
        mw = c.get('memory_write') or {}
        if mw:
            dest = mw.get('destination') if isinstance(mw.get('destination'), dict) else {}
            row['memory_write'] = {
                'capacity_bytes': dest.get('capacity_bytes'),
                'length_expression': str(mw.get('length_expression') or '')[:160],
            }
        if c.get('validated'):
            row['validated'] = c.get('validated')
        # snippets: sink line first, then via lines, then capacity declarations
        helper = str(sink.get('helper') or name)
        try:
            if helper in ('', name):
                code = from_case['code']
            else:
                target = _resolve_symbol(ida, helper)
                code = _function_body(ida, target['address'])['code'] if target else ''
        except Exception:  # noqa: BLE001
            code = ''
        picked = []
        for line in (code or '').splitlines():
            text = line.strip()
            if sink.get('api') and str(sink.get('api')) in text and text not in picked:
                picked.append(text[:220])
            if len(picked) >= 3:
                break
        if len(picked) < 3 and sink.get('via'):
            for line in (code or '').splitlines():
                text = line.strip()
                if str(sink.get('via')) in text and text not in picked:
                    picked.append(text[:220])
                if len(picked) >= 3:
                    break
        if picked:
            for ident in re.findall(r'\b([A-Za-z_]\w*)\b', picked[0]):
                for line in (code or '').splitlines():
                    text = line.strip()
                    if ident in text and '[' in text and ']' in text and text not in picked:
                        picked.append(text[:220])
                        break
                if len(picked) >= 5:
                    break
        row['snippet'] = picked
        top.append(row)
    brief = {'candidate': {'name': name, 'address': address},
             'entry_role': role.get('role'), 'chain_count': len(chains),
             'chains_top': top}
    try:
        fk = function_keep.build(chains, [], name, address,
                                 context={'entry_role': role.get('role')})
        brief['rule_gate'] = {
            'decision': fk.get('decision'), 'confirmed': fk.get('confirmed'),
            'keep_count': fk.get('keep_count'), 'review_count': fk.get('review_count'),
            'demoted_count': fk.get('demoted_count'),
            'filter_reason': fk.get('filter_reason') or '',
        }
    except Exception as exc:  # noqa: BLE001
        brief['rule_gate'] = {'decision': 'error', 'error': type(exc).__name__ + ':' + str(exc)[:160]}
    return {'tool': 'case_brief', 'address': address, 'name': name,
            'brief': brief,
            'note': ('Deterministic evidence brief; snippets are excerpts, '
                     'original evidence remains in the ledger.')}


def _compact_chain(c):
    src = c.get('source') or {}
    sink = c.get('sink') or {}
    row = {
        'source': src.get('api'), 'source_kind': src.get('kind'),
        'source_param': src.get('source_param') or src.get('param'),
        'sink': sink.get('api'), 'sink_helper': sink.get('helper'),
        'via': sink.get('via'), 'sink_category': sink.get('sink_category'),
        'chain_engine': c.get('chain_engine') or 'mango',
        'sink_verified': c.get('sink_verified'),
        'validated': c.get('validated') or None,
    }
    mw = c.get('memory_write') or {}
    if mw:
        dest = mw.get('destination') if isinstance(mw.get('destination'), dict) else {}
        row['memory_write'] = {
            'capacity_bytes': dest.get('capacity_bytes'),
            'length_expression': str(mw.get('length_expression') or '')[:160],
        }
    return row


def _static_rules(ida, args):
    """Main-branch static rule engine (statement_taint + function_keep)."""
    if main_statement_taint is None or main_function_keep is None:
        raise ValueError('main static modules are not available')
    function = _function_body(ida, args['address'])
    chains = main_statement_taint.analyze(ida, function['address'])
    if not isinstance(chains, list):
        chains = []
    role = ((_entry_role(ida, {'name': function['name']}) or {}).get('role') or {})
    fk = main_function_keep.build(chains, [], function['name'], function['address'],
                                  context={'entry_role': role.get('role')})
    rows = [_compact_chain(c) for c in sorted(chains, key=_sink_priority)[:10]]
    return {'tool': 'static_rules', 'address': function['address'],
            'name': function['name'], 'chain_count': len(chains),
            'entry_role': role.get('role'),
            'rule_gate': {
                'decision': fk.get('decision'),
                'confirmed': fk.get('confirmed'),
                'keep_count': fk.get('keep_count'),
                'review_count': fk.get('review_count'),
                'demoted_count': fk.get('demoted_count'),
                'filter_reason': fk.get('filter_reason') or '',
            },
            'chains_top': rows,
            'note': ('main-branch statement_taint + function_keep evidence; '
                     'rule decision is evidence, not an automatic verdict')}


def _action_param_chains(ida, args):
    if main_action_param is None:
        raise ValueError('main action_param module is not available')
    rows = main_action_param.analyze(ida, args['address']) or []
    return {'tool': 'action_param_chains', 'address': str(args['address']),
            'count': len(rows), 'chains': rows[:10],
            'note': ('main static action-parameter chain analysis; empty means '
                     'no action-parameter chain found by this engine')}


def _upload_flow(ida, args):
    if main_upload_flow is None:
        raise ValueError('main upload_flow module is not available')
    rows = main_upload_flow.analyze(ida, args['address']) or []
    return {'tool': 'upload_flow', 'address': str(args['address']),
            'count': len(rows), 'chains': rows[:10],
            'note': ('main static upload-filename chain analysis; empty means '
                     'no upload chain found by this engine')}


def _auth_logic(ida, args):
    if main_auth_logic is None:
        raise ValueError('main auth_logic module is not available')
    function = _function_body(ida, args['address'])
    match = main_auth_logic.find_attacker_controlled_hmac_prefix_compare(function['code'])
    return {'tool': 'auth_logic', 'address': function['address'],
            'found': bool(match), 'match': match,
            'note': 'main static auth-logic pattern (attacker-controlled HMAC prefix compare)'}


def _config_write_path(ida, args):
    """Find request handlers that write a config key (e.g. SetValue("lan.ip", ...)).

    Deterministic helper for the optional config->command policy: exact string
    lookup -> xrefs -> decompile writers -> entry_role + request API hints.
    It only returns evidence hints; the model still has to establish the data
    flow from request input to the written value and from GetValue to the sink.
    """
    key = str(args.get('key') or '').strip()
    if not key:
        raise ValueError('config_write_path requires a non-empty key')
    writer_re = re.compile(
        r'\b(' + '|'.join(re.escape(api) for api in CONFIG_WRITE_APIS)
        + r')\s*\(\s*["\']' + re.escape(key) + r'["\']', re.IGNORECASE)
    raw = ida.execute('strings', {'query': key})
    data = raw.get('data', []) if isinstance(raw, dict) else (raw or [])
    strings = [s for s in data if isinstance(s, dict) and str(s.get('string') or '') == key]
    strings = strings[:20]
    seen_functions = {}
    for item in strings:
        addr = item.get('address')
        if not addr:
            continue
        try:
            xr = ida.execute('xrefs', {'address': addr})
            refs = xr if isinstance(xr, list) else ((xr or {}).get('xrefs') or [])
        except Exception:  # noqa: BLE001
            refs = []
        for ref in refs:
            fn = (ref or {}).get('function') if isinstance(ref, dict) else None
            if not fn or not fn.get('address'):
                continue
            seen_functions.setdefault(str(fn.get('address')),
                                     {'name': fn.get('name') or '', 'via_string': addr})
    writers = []
    for faddr, meta in list(seen_functions.items())[:16]:
        try:
            code = ida.execute('decompile', {'address': faddr})
        except Exception:  # noqa: BLE001
            continue
        if not isinstance(code, str):
            code = str(code or '')
        set_lines = [line.strip()[:300] for line in code.splitlines()
                     if writer_re.search(line)]
        if not set_lines:
            continue
        fname = meta['name']
        try:
            role = (_entry_role(ida, {'name': fname}) or {}).get('role') or {}
        except Exception:  # noqa: BLE001
            role = {}
        request_apis = sorted({
            api for api in source_catalog.REQUEST_APIS
            if re.search(r'\b' + re.escape(api) + r'\s*\(', code)
        })
        request_lines = [line.strip()[:300] for line in code.splitlines()
                         if any(re.search(r'\b' + re.escape(api) + r'\s*\(', line)
                                for api in request_apis)][:5]
        writers.append({
            'name': fname, 'address': faddr, 'via_string': meta['via_string'],
            'role': role, 'is_handler': role.get('role') == 'handler',
            'request_apis': request_apis, 'request_lines': request_lines,
            'set_lines': set_lines[:5],
        })
        if len(writers) >= 8:
            break
    return {'tool': 'config_write_path', 'key': key,
            'string_count': len(strings), 'writer_count': len(writers),
            'writers': writers,
            'note': ('writers contain writer_api(key, ...) in a function reached '
                     'from the exact key string; entry_role/request_lines are '
                     'evidence hints, confirm request -> value -> setter flow')}


def _flow_chains(ida, args):
    function = _function_body(ida, args['address'])
    cache = {function['address']: function}

    def resolve(name):
        target = _resolve_symbol(ida, name)
        if not target:
            return None
        if target['address'] not in cache:
            cache[target['address']] = _function_body(ida, target['address'])
        return cache[target['address']]

    config = getattr(ida, 'config', None) or {}
    engine = flow_analysis.Extractor(
        resolve,
        max_depth=int(config.get('flow_max_depth', 3)),
        max_functions=int(config.get('flow_max_functions', 24)))
    engine.analyze(function)
    result = engine.result()
    chains = result.get('chains') if isinstance(result, dict) else []
    if not isinstance(chains, list):
        raise ValueError('flow engine returned a non-list chain result')
    breakpoints = result.get('breakpoints') if isinstance(result, dict) else []
    return {'tool': 'flow_chains', 'address': function['address'],
            'count': len(chains), 'chains': chains[:20],
            'breakpoint_count': len(breakpoints) if isinstance(breakpoints, list) else 0,
            'limitations': result.get('limitations', []) if isinstance(result, dict) else []}


def execute(ida, tool, args):
    """Run one local analysis tool and return a JSON-serializable result."""
    if tool == 'firmware_profile':
        profile = getattr(ida, 'firmware_profile', None) or {}
        return {'tool': 'firmware_profile', 'profile': profile,
                'hint_only': True, 'note': 'profile metadata is context, not evidence'}
    if tool == 'extract_chains':
        return _extract_chains(ida, args)
    if tool == 'classify_source':
        return _classify_source(ida, args)
    if tool == 'entry_role':
        return _entry_role(ida, args)
    if tool == 'case_brief':
        return _case_brief(ida, args)
    if tool == 'static_rules':
        return _static_rules(ida, args)
    if tool == 'action_param_chains':
        return _action_param_chains(ida, args)
    if tool == 'upload_flow':
        return _upload_flow(ida, args)
    if tool == 'auth_logic':
        return _auth_logic(ida, args)
    if tool == 'config_write_path':
        return _config_write_path(ida, args)
    if tool == 'candidate_queue':
        return _candidate_queue(ida, args)
    if tool == 'map_endpoints':
        return _map_endpoints(ida, args)
    if tool == 'auth_profile':
        return _auth_profile(ida, args)
    if tool == 'flow_chains':
        return _flow_chains(ida, args)
    if tool == 'backward_slices':
        return _backward_slices(ida, args)
    raise ValueError('Unknown local analysis tool: ' + str(tool))
