"""Deterministic strict-gate prefilter to save API calls without changing supported recall.

The strict supported guard requires BOTH:
  - extract_chains(address) returns at least one chain
  - entry_role(name) is 'handler'
If either is false, no model output can be a supported finding for this case
(under the current strict guard), so calling the LLM is wasted for supported
recall/precision. This module runs the two local tools (no API) and decides
whether a case is eligible for the LLM.

Fail-open: any tool error / identity mismatch returns can_support=True so the
case is still sent to the model (never skip on uncertain local state).
"""
from __future__ import annotations


def evaluate(ida, *, name, address, expected_sha256=None):
    """Return a small dict describing whether the LLM needs this case."""
    try:
        if expected_sha256:
            meta = ida.metadata() or {}
            actual = str(meta.get('sha256') or '').lower()
            if actual and actual != str(expected_sha256).lower():
                return {'can_support': True, 'skip': False, 'reason': 'metadata_sha_mismatch',
                        'chain_count': None, 'role': None, 'sha_match': False}
        ch = ida.execute('extract_chains', {'address': address})
        chain_count = int(ch.get('count') or 0) if isinstance(ch, dict) else 0
        er = ida.execute('entry_role', {'name': name})
        role = ((er.get('role') or {}).get('role') if isinstance(er, dict) else None)
        can_support = bool(chain_count > 0 and role == 'handler')
        if can_support:
            reason = 'eligible'
        elif chain_count == 0:
            reason = 'no_chain'
        else:
            reason = 'not_handler:' + str(role)
        return {'can_support': can_support, 'skip': not can_support, 'reason': reason,
                'chain_count': chain_count, 'role': role, 'sha_match': True}
    except Exception as exc:  # noqa: BLE001
        return {'can_support': True, 'skip': False,
                'reason': 'prefilter_error:' + type(exc).__name__ + ':' + str(exc)[:120],
                'chain_count': None, 'role': None, 'sha_match': None}
