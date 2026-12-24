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


def evaluate(ida, *, name, address, expected_sha256=None, allow_config_cmdi=False):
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
        chains = (ch.get('chains') or []) if isinstance(ch, dict) else []
        source_classes = (ch.get('source_classes') or {}) if isinstance(ch, dict) else {}
        er = ida.execute('entry_role', {'name': name})
        role = ((er.get('role') or {}).get('role') if isinstance(er, dict) else None)
        request_ok = any(
            isinstance(c, dict) and (c.get('source') or {}).get('kind') == 'external_input_candidate'
            for c in chains) or any(
                str(v) in {'request_getter', 'request_api'} for v in source_classes.values())
        config_cmdi_ok = bool(allow_config_cmdi) and any(
            isinstance(c, dict)
            and (c.get('source') or {}).get('kind') == 'configuration_unverified'
            and (c.get('sink') or {}).get('sink_category') == 'ci'
            and (c.get('sink') or {}).get('api') in {'doSystemCmd', 'system', 'popen'}
            for c in chains)
        request_ok = request_ok or config_cmdi_ok
        classification_errors = 0
        if chain_count > 0 and role == 'handler' and not request_ok:
            # extract_chains normally fills source_classes; if empty, verify the
            # source helpers explicitly. Unknown => cannot support; error => fail open.
            apis = sorted({str((c.get('source') or {}).get('api') or '')
                           for c in chains if isinstance(c, dict)
                           and (c.get('source') or {}).get('api')})[:6]
            for api in apis:
                if not api:
                    continue
                try:
                    cs = ida.execute('classify_source', {'name': api})
                    if isinstance(cs, dict) and cs.get('classification') in ('request_getter', 'request_api'):
                        request_ok = True
                        break
                except Exception:  # noqa: BLE001
                    classification_errors += 1
        if classification_errors and not request_ok:
            return {'can_support': True, 'skip': False, 'reason': 'request_classify_error',
                    'chain_count': chain_count, 'role': role, 'request_ok': request_ok,
                    'sha_match': True}
        can_support = bool(chain_count > 0 and role == 'handler' and request_ok)
        if can_support:
            reason = 'eligible'
        elif chain_count == 0:
            reason = 'no_chain'
        elif role != 'handler':
            reason = 'not_handler:' + str(role)
        else:
            reason = 'no_request_source'
        return {'can_support': can_support, 'skip': not can_support, 'reason': reason,
                'chain_count': chain_count, 'role': role, 'request_ok': request_ok,
                'sha_match': True}
    except Exception as exc:  # noqa: BLE001
        return {'can_support': True, 'skip': False,
                'reason': 'prefilter_error:' + type(exc).__name__ + ':' + str(exc)[:120],
                'chain_count': None, 'role': None, 'request_ok': None, 'sha_match': None}
