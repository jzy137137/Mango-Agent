"""Alignment check between fwmap/Ghidra endpoint addresses and IDA functions.

fwmap m2 emits callsite addresses plus Ghidra function names. Before an Agent
passes those addresses to local IDA tools, we verify that IDA resolves the same
function. This is a diagnostic, not a silent address translator.
"""
from __future__ import annotations

import re


def normalize_address(value):
    text = str(value or '').strip()
    if re.fullmatch(r'[0-9a-fA-F]{1,16}', text):
        return hex(int(text, 16))
    if re.fullmatch(r'0x[0-9a-fA-F]+', text, re.I):
        return hex(int(text, 16))
    return text


def _suffix(name):
    match = re.search(r'([0-9a-fA-F]{4,})$', str(name or '').strip())
    if not match:
        return ''
    return hex(int(match.group(1), 16))


def _same_entity(fw_name, ida_name):
    if not fw_name or not ida_name:
        return False
    left = str(fw_name).strip().casefold()
    right = str(ida_name).strip().casefold()
    if left == right:
        return True
    # Ghidra's FUN_00484be0 and IDA's sub_484BE0 can refer to the same address.
    return bool(_suffix(left) and _suffix(left) == _suffix(right))


def compare_endpoints(endpoints, ida, limit=25):
    rows = []
    for item in (endpoints or [])[:limit]:
        address = normalize_address(item.get('address'))
        fw_name = item.get('handler_name') or item.get('function') or ''
        row = {'uri': item.get('uri'), 'address': address,
               'fwmap_function': item.get('function'),
               'fwmap_handler': item.get('handler_name'),
               'ida_function': None, 'ida_address': None,
               'resolved_by': None, 'status': 'unresolved'}
        resolved = None
        is_hex_address = bool(re.fullmatch(r'0x[0-9a-fA-F]+', address))
        if is_hex_address:
            try:
                resolved = ida.execute('function_at', {'address': address})
                row['resolved_by'] = 'address'
            except Exception:
                resolved = None
        if not (isinstance(resolved, dict) and resolved.get('address')) and item.get('handler_name'):
            # fwmap can map a route to a handler through a dispatch table without
            # exposing a code address ("table"). Fall back to the handler name.
            try:
                resolved = ida.execute('function_by_name', {'name': item['handler_name']})
                if isinstance(resolved, dict) and resolved.get('address'):
                    row['resolved_by'] = 'handler_name'
            except Exception:
                resolved = None
        if isinstance(resolved, dict) and resolved.get('address'):
            row['ida_address'] = normalize_address(resolved.get('address'))
            row['ida_function'] = resolved.get('name') or item.get('handler_name')
            if _same_entity(fw_name, row['ida_function']):
                row['status'] = 'match'
            elif fw_name:
                row['status'] = 'mismatch'
            else:
                row['status'] = 'resolved_no_fwmap_name'
        rows.append(row)
    counts = {'checked': len(rows)}
    for status in ('match', 'mismatch', 'resolved_no_fwmap_name', 'unresolved'):
        counts[status] = sum(1 for row in rows if row['status'] == status)
    if counts['mismatch']:
        alignment = 'mismatch'
    elif counts['match']:
        alignment = 'partial' if counts['unresolved'] or counts['resolved_no_fwmap_name'] else 'aligned'
    else:
        alignment = 'unverified'
    return {
        'summary': counts,
        'alignment': alignment,
        'checked_endpoints': rows,
        'notes': [
            'fwmap addresses are treated as callsites; IDA function_at resolves the containing function.',
            'FUN_<hex> and sub_<hex> suffixes are compared as the same address-based entity.',
            'This check does not rewrite addresses; mismatches require manual mapping.',
        ],
    }


def check_current_ida(binary, registry, ida, limit=25):
    metadata = ida.metadata()
    ida_sha = str((metadata or {}).get('sha256') or '').lower()
    binary_sha = _sha256(binary)
    report = {'binary': str(binary), 'ida_binary': (metadata or {}).get('path'),
              'binary_sha256': binary_sha, 'ida_sha256': ida_sha,
              'same_binary': bool(ida_sha and ida_sha == binary_sha.lower())}
    if not report['same_binary']:
        report.update({'alignment': 'binary_mismatch',
                       'error': 'IDA is not loaded with the fwmap target binary'})
        return report
    result = registry.execute('plugin.fwmap.m2', {'binary': str(binary)})['result']
    endpoints = (result.get('result') or {}).get('endpoints') or []
    comparison = compare_endpoints(endpoints, ida, limit=limit)
    report.update(comparison)
    report['fwmap_summary'] = result.get('summary')
    report['fwmap_limits'] = result.get('limits')
    report['shown_endpoints'] = len(endpoints)
    return report


def _sha256(path):
    import hashlib
    from pathlib import Path
    digest = hashlib.sha256()
    with Path(path).open('rb') as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()
