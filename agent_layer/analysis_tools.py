"""Read-only adapters that expose existing analysis modules to the agent.

These are not new analysis engines. They call the same statement/ctree/source/
entry modules that the study pipeline uses, so the model can actively query the
project's existing analysis capabilities instead of only low-level IDA methods.
Results are recorded by ``agent.record`` like any other tool, and they remain
evidence, never a final keep decision.
"""
from __future__ import annotations

import re

import ctree_taint
import entry_chain
import source_catalog
import statement_taint

# Exact argument names are part of the tool protocol; the agent gate rejects
# unknown or missing arguments just like it does for IDA JSON-RPC tools.
TOOLS = {
    'extract_chains': {'address'},
    'classify_source': {'name'},
    'entry_role': {'name'},
}
CALL = re.compile(r'\b([A-Za-z_]\w*)\s*\(')
KNOWN_SOURCES = frozenset(source_catalog.REQUEST_APIS) | frozenset(source_catalog.CONFIG_APIS)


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
    if engine == 'statement':
        rows = statement_taint.analyze(ida, address)
    elif engine in {'own_ctree', 'ctree'}:
        rows = ctree_taint.analyze(ida, address)
    else:
        raise ValueError(f'extract_chains does not support chain_engine={engine!r}')
    if not isinstance(rows, list):
        raise ValueError('analysis engine returned a non-list chain result')
    source_classes = _source_classes(ida, address, rows)
    return {'tool': 'extract_chains', 'address': address,
            'requested_address': requested, 'engine': engine,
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


def execute(ida, tool, args):
    """Run one local analysis tool and return a JSON-serializable result."""
    if tool == 'extract_chains':
        return _extract_chains(ida, args)
    if tool == 'classify_source':
        return _classify_source(ida, args)
    if tool == 'entry_role':
        return _entry_role(ida, args)
    raise ValueError('Unknown local analysis tool: ' + str(tool))
