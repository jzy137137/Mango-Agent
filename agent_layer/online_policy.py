"""Per-run online search/fetch policy and cost caps for the cloud Agent.

Policy is intentionally simple and program-enforced:

  * offline_mode / offline_tools always wins (online blocked);
  * allow_online_tools defaults to False in every Agent mode;
  * only an explicit --allow-online (tool-discover / explore / auto) opens it;
  * per-run caps bound the amount of potentially billable work:
        online_max_searches (online search calls)
        online_max_fetches  (fetch/card retrieval calls)
        online_max_queries  (max_queries per online search)
        online_max_results  (limit per online search)
  * prefer the offline index first; new candidates need an explicit online=true.

Cost upper bound is a conservative proxy (no cache discount): each allowed
online search may issue up to online_max_queries Search requests and each fetch
is one Fetch request; the toolsearch plugin currently prices each at ¥0.005.
Actual cost is whatever the plugin reports (cache hits are free).
"""
from __future__ import annotations

DEFAULTS = {
    'online_max_searches': 2,
    'online_max_fetches': 2,
    'online_max_queries': 2,
    'online_max_results': 8,
}
SEARCH_COST_CNY = 0.005
FETCH_COST_CNY = 0.005
DEFAULTS['online_cost_upper_bound_cny'] = round(
    DEFAULTS['online_max_searches'] * DEFAULTS['online_max_queries'] * SEARCH_COST_CNY
    + DEFAULTS['online_max_fetches'] * FETCH_COST_CNY, 3)


def caps_from(state=None, config=None):
    """Return effective integer caps (state > config > defaults)."""
    state = state or {}
    config = config or {}
    caps = {}
    for key, default in DEFAULTS.items():
        if key.startswith('online_max_'):
            value = state.get(key, config.get(key, default))
            if type(value) is not int or value < 1:
                value = default
            caps[key] = value
    return caps


def offline_disabled(state=None, config=None):
    state = state or {}
    config = config or {}
    return bool(config.get('offline_mode') or config.get('offline_tools')
                or state.get('offline_mode') or state.get('offline_tools'))


def allow_online(state=None, config=None):
    state = state or {}
    config = config or {}
    if offline_disabled(state, config):
        return False
    return bool(state.get('allow_online_tools'))


def counts(state, config=None):
    """Executed online search/fetch calls derived from the evidence ledger."""
    searches = fetches = 0
    for item in state.get('evidence') or []:
        tool = str(item.get('tool') or '')
        args = item.get('args') or {}
        if tool == 'plugin.toolsearch.search' and args.get('online'):
            searches += 1
        elif tool == 'plugin.toolsearch.fetch':
            fetches += 1
        elif tool == 'plugin.toolsearch.cards' and not offline_disabled(state, config):
            # cards can fetch up to `limit` pages (default 2) when not offline
            try:
                limit = int(args.get('limit') or 2)
            except (TypeError, ValueError):
                limit = 2
            fetches += max(1, min(limit, 8))
    return {'online_searches': searches, 'online_fetches': fetches}


def cost_upper_bound_cny(state, config=None):
    """Conservative cost proxy for the online activity actually in evidence."""
    caps = caps_from(state, config)
    total = 0.0
    for item in state.get('evidence') or []:
        tool = str(item.get('tool') or '')
        args = item.get('args') or {}
        if tool == 'plugin.toolsearch.search' and args.get('online'):
            try:
                queries = int(args.get('max_queries') or 1)
            except (TypeError, ValueError):
                queries = 1
            queries = max(1, min(queries, caps['online_max_queries']))
            total += queries * SEARCH_COST_CNY
        elif tool == 'plugin.toolsearch.fetch':
            total += FETCH_COST_CNY
        elif tool == 'plugin.toolsearch.cards' and not offline_disabled(state, config):
            try:
                limit = int(args.get('limit') or 2)
            except (TypeError, ValueError):
                limit = 2
            total += max(1, min(limit, 8)) * FETCH_COST_CNY
    return round(total, 3)


def policy(state=None, config=None):
    caps = caps_from(state, config)
    counts_now = counts(state or {}, config)
    return {
        'allow_online': allow_online(state, config),
        'offline_disabled': offline_disabled(state, config),
        **caps,
        'used': counts_now,
        'remaining': {
            'online_searches': max(0, caps['online_max_searches'] - counts_now['online_searches']),
            'online_fetches': max(0, caps['online_max_fetches'] - counts_now['online_fetches']),
        },
        'cost_upper_bound_cny': cost_upper_bound_cny(state, config),
    }


def prompt_for(state=None, config=None):
    pol = policy(state, config)
    if pol['offline_disabled']:
        return ('Online search/fetch is disabled by offline_mode/offline_tools for this run. '
                'Call plugin.toolsearch.search with online=false (or omit online).')
    if not pol['allow_online']:
        return ('Online search/fetch is disabled (online_not_allowed) for this run. '
                'Call plugin.toolsearch.search with online=false (or omit online); '
                'if the task needs brand-new candidates, report missing_evidence/next_steps '
                'for the operator (they can rerun with --allow-online).')
    return ('Online search/fetch is explicitly allowed for this run, but prefer the offline index first. '
            'Only pass online=true to plugin.toolsearch.search when the task asks for new candidates '
            'or the offline index is insufficient. Caps: at most '
            f"{pol['online_max_searches']} online search call(s), {pol['online_max_fetches']} fetch call(s), "
            f"max_queries<={pol['online_max_queries']}, limit<={pol['online_max_results']}; "
            'remaining now: '
            f"{pol['remaining']['online_searches']} search(es) / {pol['remaining']['online_fetches']} fetch(es). "
            'Never treat search/card results as vulnerability evidence.')
