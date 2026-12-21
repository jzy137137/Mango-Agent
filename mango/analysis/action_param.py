"""Recover parsed action-parameter -> shell-wrapper chains.

Target example: D-Link HNAP handlers that loop over (key, value) pairs, match
the key with strcmp like "TZLocation"/"fpath", load the value from a pointer,
then pass it unquoted to _exec_cmd / a shell sink.  This is a conservative
fallback for handlers that parse action-name/value pairs instead of calling a
known request getter.  It joins multiline calls before parsing and cites the
comparison and sink statement indices.
"""
from __future__ import annotations
import re
from mango.analysis import statement_taint

_WRITE_CALLS = {
    'snprintf', 'sprintf', 'strcpy', 'strncpy', 'strcat', 'strncat',
    'memcpy', 'memmove', 'strlcpy', 'strlcat',
}
_SHELL_CALLS = {
    'system', '_system', 'popen', 'FCGI_popen', 'doSystemCmd', 'doSystem',
    'CsteSystem', 'twsystem', 'execv', 'execve', 'execvp', 'execveat',
}
_WRAPPERS = {'_exec_cmd'}
_PARAM_NAME = re.compile(r'^[A-Za-z_][A-Za-z0-9_.\-]{1,48}$')
_HEX = re.compile(r'0x[0-9a-fA-F]+')


def _logical(lines):
    """Yield (start_index, joined_text) for statements possibly split over lines."""
    i = 0
    while i < len(lines):
        start = i
        text = (lines[i].get('text') or '').strip()
        while text.count('(') > text.count(')') and i + 1 < len(lines):
            i += 1
            text += ' ' + (lines[i].get('text') or '').strip()
        yield start, text
        i += 1


def _literal_arg(args):
    for a in args or []:
        m = re.fullmatch(r'"((?:\\.|[^"\\])*)"', a.strip())
        if m and _PARAM_NAME.match(m.group(1)):
            return m.group(1)
    return ''


def _value_ident(expr):
    """Last identifier in a destination expression such as '(char *)v37'."""
    names = re.findall(r'[A-Za-z_]\w*', str(expr or ''))
    while names and names[0] in {'char', 'const', 'void', 'int', 'unsigned'}:
        names = names[1:]
    return names[-1] if names else ''


def _mentions(text, names):
    # Ignore identifiers inside string literals: e.g. a %s format conversion
    # must not taint a local variable called ``s``.
    stripped = re.sub(r'"(?:\\.|[^"\\])*"', '""', str(text or ''))
    return any(re.search(rf'\b{re.escape(name)}\b', stripped)
               for name in names if name)


_STACK_DECL = re.compile(
    r'\b([A-Za-z_]\w*)(?:\[[^\]]*\])?\s*;\s*//.*?\[xsp\+([0-9A-Fa-f]+)h\]')


def _stack_offsets(lines):
    """Map local variable names to their xsp offsets from decompiler comments."""
    offsets = {}
    for line in lines:
        match = _STACK_DECL.search(str(line.get('text') or ''))
        if match:
            try:
                offsets[match.group(1)] = int(match.group(2), 16)
            except ValueError:
                pass
    return offsets


def _param_names(info):
    first = (info.get('lines') or [{}])[0].get('text', '')
    match = re.search(r'\((.*)\)', first)
    if not match:
        return []
    return [re.findall(r'[A-Za-z_]\w*', part)[-1]
            for part in match.group(1).split(',') if part.strip()]


def _field_offset(text, param):
    match = re.search(rf'\b{re.escape(param)}\s*\+\s*(0x[0-9a-fA-F]+|\d+)', str(text or ''))
    return int(match.group(1), 0) if match else None


def _callee_info(ida, name):
    cache = getattr(ida, '_action_param_callee_cache', None)
    if cache is None:
        cache = {}
        ida._action_param_callee_cache = cache
    if name in cache:
        return cache[name]
    result = None
    try:
        function = ida.execute('function_by_name', {'name': name})
        address = function.get('address') if isinstance(function, dict) else function
        if address:
            result = ida.execute('decompiler_info', {'address': address})
            result = (address, result)
    except Exception:
        result = None
    cache[name] = result
    return result


def _callee_transfer(callee, arg_index, field_offset):
    """Summarize a callee for one tainted input field.

    Returns ('field', [(out_arg_index, out_offset), ...]) when the value is
    copied into a field of an output struct, or ('sink', details) when it
    reaches a shell wrapper in the callee.
    """
    address, info = callee
    lines = (info or {}).get('lines') or []
    params = _param_names(info)
    if arg_index >= len(params):
        return None
    param = params[arg_index]
    statements = list(_logical(lines))
    derived = set()
    for _, text in statements:
        for lhs, rhs in statement_taint._assignments_in(
                re.sub(r'"(?:\\.|[^"\\])*"', '""', text)):
            if _field_offset(rhs, param) == field_offset:
                derived.add(lhs)
    if not derived:
        return None
    for _ in range(2):
        for _, text in statements:
            for lhs, rhs in statement_taint._assignments_in(
                    re.sub(r'"(?:\\.|[^"\\])*"', '""', text)):
                if _mentions(rhs, derived):
                    derived.add(lhs)
    outputs = set()
    for start, text in statements:
        for call, args, _ in statement_taint._calls(text):
            if call in _WRITE_CALLS and len(args) >= 2:
                if not any(_mentions(value, derived) for value in args[1:]):
                    continue
                for index, name in enumerate(params):
                    offset = _field_offset(args[0], name)
                    if offset is not None:
                        outputs.add((index, offset))
            sink = _sink_from_call(call, args, start, text, derived)
            if sink:
                return 'sink', sink
    return ('field', sorted(outputs)) if outputs else None


def _sink_from_call(call, args, start, text, derived):
    """Return a command-sink descriptor if this call consumes the derived value."""
    if call in _WRAPPERS and len(args) >= 5 and '%s' in args[4]:
        for position in range(5, len(args)):
            if _mentions(args[position], derived):
                return {'api': 'system', 'wrapper': call, 'arguments': list(args),
                        'argument_index': position, 'via': args[position],
                        'callee_index': start, 'callee_code': text}
    elif call in _SHELL_CALLS and args:
        for position, value in enumerate(args):
            if _mentions(value, derived):
                return {'api': call, 'wrapper': '', 'arguments': list(args),
                        'argument_index': position, 'via': value,
                        'callee_index': start, 'callee_code': text}
    return None


def _cross_function_chains(ida, address, lines, stmts, sources, evidence_id,
                           direct_pairs):
    """Follow a source field through one helper into a struct, then a shell sink.

    Restricted to stack-local struct fields (xsp offsets from Hex-Rays
    declarations).  It is intentionally narrow: helper calls with &local and
    plain local struct arguments, matching one field transform chain.
    """
    offsets = _stack_offsets(lines)
    chains, seen = [], set()
    for source_var, param, src_line, assign_line in sources:
        if (src_line, param) in direct_pairs or source_var not in offsets:
            continue
        derived = {source_var}
        fields = set()
        for start, text in stmts:
            if start < assign_line:
                continue
            for lhs, rhs in statement_taint._assignments_in(
                    re.sub(r'"(?:\\.|[^"\\])*"', '""', text)):
                if _mentions(rhs, derived):
                    derived.add(lhs)
            for call, args, _ in statement_taint._calls(text):
                if not call.startswith(('sub_', 'fun_')):
                    continue
                for argument_index, argument in enumerate(args):
                    callee = None
                    # &struct passed to a helper; source variable may be a
                    # field of that stack struct at (source xsp - base xsp).
                    address_of = re.search(r'&\s*([A-Za-z_]\w*)', argument)
                    if address_of and address_of.group(1) in offsets:
                        base = address_of.group(1)
                        base_offset = offsets[base]
                        for value in derived:
                            if value not in offsets:
                                continue
                            delta = offsets[value] - base_offset
                            if not (0 <= delta <= 0x1000):
                                continue
                            callee = _callee_info(ida, call)
                            if not callee:
                                continue
                            result = _callee_transfer(callee, argument_index, delta)
                            if result and result[0] == 'field':
                                for out_index, out_offset in result[1]:
                                    if out_index < len(args):
                                        fields.add((_value_ident(args[out_index]), out_offset))
                    # Plain struct variable later passed to another helper that
                    # reads the tainted field and reaches the sink.
                    base = _value_ident(argument)
                    for field_base, field_offset in fields:
                        if base != field_base:
                            continue
                        callee = callee or _callee_info(ida, call)
                        if not callee:
                            continue
                        result = _callee_transfer(callee, argument_index, field_offset)
                        if not result or result[0] != 'sink':
                            continue
                        sink = result[1]
                        key = (start, sink['callee_index'], param)
                        if key in seen:
                            continue
                        seen.add(key)
                        chains.append({
                            'source': {'api': 'action_parameter',
                                       'kind': 'external_input_candidate',
                                       'index': src_line,
                                       'code': lines[src_line].get('text', '').strip(),
                                       'source_param': param, 'weak': False,
                                       'function_address': address, 'evidence_id': evidence_id,
                                       'location': {'function_address': address,
                                                    'evidence_id': evidence_id, 'index': src_line}},
                            'sink': {'api': sink['api'], 'arguments': sink['arguments'],
                                     'argument_index': sink['argument_index'],
                                     'via': sink['via'], 'index': start,
                                     'code': sink['callee_code'], 'wrapper': sink['wrapper'],
                                     'induced_sink': bool(sink['wrapper']),
                                     'helper': sink['wrapper'] or None,
                                     'deep_verified': False, 'sink_category': 'ci',
                                     'function_address': address, 'evidence_id': evidence_id,
                                     'callee_address': callee[0], 'callee_name': call,
                                     'callee_index': sink['callee_index'],
                                     'location': {'function_address': address,
                                                  'evidence_id': evidence_id, 'index': start}},
                            'induced_source': False, 'numeric_narrowed': False,
                            'taint_killed': False, 'bounded_source': None,
                            'sink_verified': None, 'propagation': [{'via': source_var}],
                            'guard': '', 'memory_write': {}, 'chain_engine': 'action_param',
                            'outer_parameter_index': None, 'validated': None,
                        })
    return chains


def analyze(ida, address, evidence_id='E0001'):
    info = ida.execute('decompiler_info', {'address': address})
    lines = (info or {}).get('lines') or []
    stmts = list(_logical(lines))
    # find parsed-value assignments tied to key comparisons
    sources = []
    for pos, (start, text) in enumerate(stmts):
        for call, args, _ in statement_taint._calls(text):
            if call not in {'strcmp', 'strncmp'} or len(args) < 2:
                continue
            literal = _literal_arg(args)
            if not literal:
                continue
            # Scan the following few logical statements for an assignment from a
            # pointer/array element, before another strcmp branch starts.
            for j in range(pos + 1, min(pos + 6, len(stmts))):
                _, body = stmts[j]
                if 'strcmp' in body:
                    break
                for lhs, rhs in statement_taint._assignments_in(
                        re.sub(r'"(?:\\.|[^"\\])*"', '""', body)):
                    if re.match(r'^\s*(?:\([^)]*\)\s*)*\*', rhs) or '[' in rhs:
                        if lhs not in [s[0] for s in sources]:
                            sources.append((lhs, literal, start, j))
                # assignment is normally contained in the first statement
                if any(s[0] and s[2] == start for s in sources):
                    break
    chains = []
    seen = set()
    for var, param, src_line, assign_line in sources:
        derived = {var}
        order = [var]
        offsets = set()
        alias_offsets = {}
        for start, text in stmts:
            if start < assign_line:
                continue
            for lhs, rhs in statement_taint._assignments_in(
                    re.sub(r'"(?:\\.|[^"\\])*"', '""', text)):
                alias_offsets.setdefault(lhs, set()).update(_HEX.findall(rhs))
                if _mentions(rhs, derived) and lhs not in derived:
                    derived.add(lhs); order.append(lhs)
            for call, args, _ in statement_taint._calls(text):
                if call in _WRITE_CALLS and len(args) >= 2:
                    offsets.update(_HEX.findall(args[0]))
                    vals = ' '.join(args[1:])
                    if _mentions(vals, derived) or any(o in vals for o in offsets):
                        dest = _value_ident(args[0])
                        if dest and dest not in derived:
                            derived.add(dest); order.append(dest)
        for name in derived:
            offsets.update(alias_offsets.get(name, ()))
        def carries(expr):
            return _mentions(expr, derived) or any(o in str(expr) for o in offsets)
        for start, text in stmts:
            if start < assign_line:
                continue
            for call, args, _ in statement_taint._calls(text):
                api = via = wrapper = ''; argi = None
                if call in _SHELL_CALLS and args:
                    for k, a in enumerate(args):
                        if carries(a):
                            api, via, argi = call, a, k; break
                elif call in _WRAPPERS and len(args) >= 5:
                    fmt = args[4]
                    if '%s' not in fmt:
                        continue
                    for k in range(5, len(args)):
                        if carries(args[k]):
                            api, via, argi, wrapper = 'system', args[k], k, call; break
                if not api:
                    continue
                key = (start, api, argi, via, param)
                if key in seen:
                    continue
                seen.add(key)
                chains.append({
                    'source': {'api': 'action_parameter', 'kind': 'external_input_candidate',
                               'index': src_line, 'code': lines[src_line].get('text','').strip(),
                               'source_param': param, 'weak': False,
                               'function_address': address, 'evidence_id': evidence_id,
                               'location': {'function_address': address, 'evidence_id': evidence_id, 'index': src_line}},
                    'sink': {'api': api, 'arguments': list(args), 'argument_index': argi,
                             'via': via, 'index': start, 'sink_category': 'ci', 'code': text,
                             'wrapper': wrapper, 'induced_sink': bool(wrapper),
                             'helper': wrapper or None, 'deep_verified': False,
                             'function_address': address, 'evidence_id': evidence_id,
                             'location': {'function_address': address, 'evidence_id': evidence_id, 'index': start}},
                    'induced_source': False, 'numeric_narrowed': False, 'taint_killed': False,
                    'bounded_source': None, 'sink_verified': None,
                    'propagation': [{'via': n} for n in order[:24]],
                    'guard': '', 'memory_write': {},
                    'chain_engine': 'action_param', 'outer_parameter_index': None, 'validated': None,
                })
    direct_pairs = {(chain['source'].get('index'), chain['source'].get('source_param'))
                    for chain in chains}
    chains.extend(_cross_function_chains(
        ida, address, lines, stmts, sources, evidence_id, direct_pairs))
    return chains
