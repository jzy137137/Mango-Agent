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
