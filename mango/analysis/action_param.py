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
    return chains
