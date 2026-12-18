"""Evidence-backed endpoint hints; mapping and access verification are distinct."""
import re
from mango.analysis.flow_analysis import split_args, masked, statements
from mango.core.memory_model import strip_casts

REGISTRATIONS = {'websFormDefine': (0, 1), 'websUrlHandlerDefine': (0, 3)}


def looks_like_dynamic_endpoint(value):
    """Keep likely HTTP dispatch names; static assets are not handler mappings."""
    value = str(value or '').strip()
    low = value.lower()
    return (low.startswith(('/goform/', '/cgi-bin/', '/cgi/'))
            or low.endswith('.cgi')
            or low in {'/goform', '/cgi-bin'})


def compare_chain_hint(endpoint, function, evidence_id, reference):
    """An endpoint xref inside a strcmp-like function is a lead, not a handler proof."""
    code = str(function.get('code', ''))
    if not re.search(r'\b(?:strcmp\w*|strncmp\w*|strcasecmp\w*|strstr)\s*\(', code, re.I):
        return None
    if endpoint not in code:
        return None
    return {
        'endpoint': endpoint,
        'handler': None,
        'handler_address': None,
        'method': 'strcmp-chain-xref',
        'mapping_status': 'candidate',
        'access_conditions_status': 'unverified',
        'evidence': {'evidence_id': evidence_id, 'function_address': function.get('address'),
                     'function_name': function.get('name'), 'reference': reference,
                     'code_excerpt': next((line.strip() for line in code.splitlines()
                                           if endpoint in line and re.search(r'strcmp|strncmp|strcasecmp|strstr', line, re.I)),
                                          '')},
        'gaps': ['发现接口字符串比较线索，但尚未解析相等分支上的实际处理函数'],
    }


def extract(function, resolve):
    _, rows = statements(function['code'])
    result = []
    for row in rows:
        code = row['code']
        match = re.search(r'\b(' + '|'.join(REGISTRATIONS) + r')\s*\((.*)\)\s*$', code, re.S)
        pairs = []
        if match:
            args = split_args(match[2])
            route_index, handler_index = REGISTRATIONS[match[1]]
            if len(args) > max(route_index, handler_index):
                pairs.append((args[route_index], args[handler_index], 'registration'))
        # Literal dispatch-table entries are hints, not proof of how the table is used.
        if not match and not re.search(r'\b[A-Za-z_]\w*\s*\(', masked(code)):
            pairs += [(m[1], m[2], 'table_literal_hint') for m in re.finditer(
                r'("(?:\\.|[^"\\])*")\s*,\s*&?\s*([A-Za-z_]\w*)', code)]
        for route, handler, method in pairs:
            route_match = re.fullmatch(r'"([^"\\]*)"', strip_casts(route))
            handler_match = re.fullmatch(r'&?\s*([A-Za-z_]\w*)', strip_casts(handler))
            if not route_match or not handler_match:
                continue
            evidence = {'evidence_id': function['evidence_id'], 'statement': row['index'],
                        'function_address': function['address'], 'code': code}
            try:
                target = resolve(handler_match[1])
                address = target['address'] if target else None
            except Exception:
                address = None
            result.append({'endpoint': route_match[1], 'handler': handler_match[1],
                'handler_address': address, 'method': method, 'evidence': evidence,
                'mapping_status': 'found' if address and method == 'registration' else 'candidate',
                'access_conditions_status': 'unverified',
                'gaps': [] if address else ['handler symbol unresolved']})
    return result


def xref_hints(route, evidence):
    return [{'endpoint': route, 'handler_address': ref.get('function', {}).get('address') if ref.get('function') else None,
             'method': 'string_xref', 'mapping_status': 'candidate',
             'access_conditions_status': 'unverified', 'evidence_id': evidence['id'],
             'reference': ref, 'gaps': ['xref does not prove dispatch or callback binding']}
            for ref in evidence['result'] if isinstance(ref, dict)]
