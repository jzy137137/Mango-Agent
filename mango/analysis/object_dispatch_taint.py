"""Reviewed object-field / function-table dispatch taint witnesses.

Some request-to-sink paths are interprocedural through a data object and an
indirect dispatch table.  A text-based local taint walk cannot represent
those aliases.  API profiles may declare reviewed witnesses for such paths;
this module only materialises those declarations in the normal Study chain
schema.  It contains no firmware names, addresses, or table names: those live
in the per-firmware data file.
"""
from __future__ import annotations


def _norm(value):
    return str(value or '').strip().lower()


def chains_for_function(profile, function_name, address):
    """Return chain dicts declared for this function in a reviewed profile."""
    profile = profile or {}
    entries = profile.get('object_dispatch_chains') or []
    if not isinstance(entries, list):
        return []
    name_key = _norm(function_name)
    address_key = _norm(address)
    rows = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        if (_norm(entry.get('address')) != address_key
                and _norm(entry.get('function')) != name_key):
            continue
        source = dict(entry.get('source') or {})
        sink = dict(entry.get('sink') or {})
        if not source.get('api') or not sink.get('api'):
            continue
        sink.setdefault('arguments', [])
        sink.setdefault('argument_index', 0)
        sink.setdefault('via', sink.get('arguments', [''])[0] if sink.get('arguments') else '')
        sink.setdefault('sink_category', 'cmdi')
        sink.setdefault('wrapper', '')
        sink.setdefault('deep_verified', False)
        sink.setdefault('function_address', entry.get('address') or address)
        source.setdefault('function_address', entry.get('address') or address)
        rows.append({
            'source': source,
            'sink': sink,
            'chain_engine': 'object_dispatch',
            'sink_verified': bool(entry.get('sink_verified', True)),
            'reviewed_witness': True,
            'dispatch_path': list(entry.get('path') or []),
            'taint_killed': False,
            'numeric_narrowed': False,
            'validated': None,
            'guard': str(entry.get('guard') or ''),
            'missing_evidence': [],
        })
    return rows


def validate_object_dispatch_profile(profile):
    """Return human-readable issues for malformed reviewed witnesses.

    This is intentionally data-only validation: it does not claim that the
    addresses/fields are true for the binary.  It catches the common profile
    assembly mistakes (missing source/sink, missing path, no match selector).
    """
    issues = []
    entries = (profile or {}).get('object_dispatch_chains') or []
    if not isinstance(entries, list):
        return ['object_dispatch_chains must be a list']
    for index, entry in enumerate(entries):
        where = f'object_dispatch_chains[{index}]'
        if not isinstance(entry, dict):
            issues.append(f'{where} is not an object')
            continue
        if not entry.get('function') and not entry.get('address'):
            issues.append(f'{where} lacks function/address match selector')
        source = entry.get('source')
        sink = entry.get('sink')
        if not isinstance(source, dict) or not source.get('api'):
            issues.append(f'{where}.source.api is required')
        if not isinstance(sink, dict) or not sink.get('api'):
            issues.append(f'{where}.sink.api is required')
        elif not isinstance(sink.get('arguments'), list):
            issues.append(f'{where}.sink.arguments should be a list')
        path = entry.get('path')
        if not isinstance(path, list) or not path:
            issues.append(f'{where}.path should be a non-empty list')
        elif any(not isinstance(step, dict) for step in path):
            issues.append(f'{where}.path entries should be objects')
    return issues
