"""Read-only external tool discovery plugin.

The plugin only *recommends* tools. It never downloads, installs, or executes
a candidate. Offline search uses the curated capability index in this folder;
optional online search calls the public GitHub repository search API and marks
the results as untrusted external hints.
"""
from __future__ import annotations

import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
INDEX_PATH = ROOT / 'index.json'
TOKEN_RE = re.compile(r'[a-z0-9_+.#-]{2,}|[\u4e00-\u9fff]{2,}')
FIELD_WEIGHTS = (
    ('name', 5),
    ('id', 4),
    ('capabilities', 4),
    ('keywords', 4),
    ('description', 2),
    ('recommended_for', 2),
    ('caveats', 1),
)


def _load_index():
    data = json.loads(INDEX_PATH.read_text(encoding='utf-8'))
    tools = data.get('tools') if isinstance(data, dict) else None
    if not isinstance(tools, list):
        raise RuntimeError('tool index has no tools list')
    return [item for item in tools if isinstance(item, dict) and item.get('id')]


def _terms(text):
    terms = []
    for raw in TOKEN_RE.findall(str(text or '').lower()):
        term = raw.strip('.-+#')
        if len(term) >= 2 and term not in terms:
            terms.append(term)
    return terms


def _field_text(entry, field):
    value = entry.get(field, '')
    if isinstance(value, list):
        return ' '.join(str(item) for item in value).lower()
    return str(value).lower()


def _score(entry, terms, query, capability):
    score = 0
    matched = []
    for field, weight in FIELD_WEIGHTS:
        text = _field_text(entry, field)
        for term in terms:
            if term in text:
                score += weight
                if term not in matched:
                    matched.append(term)
    if capability:
        cap_terms = _terms(capability)
        cap_text = ' '.join([
            _field_text(entry, 'capabilities'),
            _field_text(entry, 'keywords'),
            _field_text(entry, 'description'),
        ])
        for term in cap_terms:
            if term in cap_text:
                score += 3
                if term not in matched:
                    matched.append(term)
    phrase = ' '.join(str(query or '').lower().split())
    if phrase and len(phrase) >= 3 and phrase in _field_text(entry, 'name') + ' ' + _field_text(entry, 'description'):
        score += 3
    return score, matched


def _card(entry, score=None, matched=None):
    card = {
        'id': entry.get('id'),
        'name': entry.get('name'),
        'repo': entry.get('repo'),
        'description': entry.get('description'),
        'capabilities': entry.get('capabilities') or [],
        'languages': entry.get('languages') or [],
        'dependencies': entry.get('dependencies') or [],
        'platforms': entry.get('platforms') or [],
        'license': entry.get('license'),
        'maturity': entry.get('maturity'),
        'cost': entry.get('cost'),
        'safety': entry.get('safety'),
        'local_status': entry.get('local_status'),
        'integrated': bool(entry.get('integrated')),
        'recommended_for': entry.get('recommended_for') or [],
        'caveats': entry.get('caveats') or [],
        'install_hint': entry.get('install_hint', 'Not installed by this plugin; obtain human approval and validate in a sandbox before adapting.'),
        'recommendation_only': True,
        'install_allowed': False,
    }
    if score is not None:
        card['score'] = score
        card['matched_terms'] = matched or []
        if matched:
            card['why_recommended'] = (
                'matched query/capability terms: ' + ', '.join(matched[:8]))
        elif score:
            card['why_recommended'] = 'matched the curated capability index'
    return card


def _offline_search(arguments, entries):
    query = str(arguments.get('query') or '')
    capability = str(arguments.get('capability') or '')
    limit = arguments.get('limit', 8)
    if type(limit) is not int or not 1 <= limit <= 20:
        limit = 8
    terms = _terms(query) + (_terms(capability) if capability else [])
    phrases = []
    for part in (query, capability):
        for piece in re.split(r'[\s,，;；/]+', str(part or '').strip()):
            if len(piece) >= 2:
                phrases.append(piece.lower())
    ranked = []
    for entry in entries:
        score, matched = _score(entry, terms, query, capability)
        if score <= 0:
            # Basic substring fallback for short CJK/English phrases that the
            # tokenizer may not split into words.
            haystack = ' '.join(_field_text(entry, field) for field, _ in FIELD_WEIGHTS)
            if any(piece in haystack for piece in phrases):
                score = 1
        if score > 0:
            ranked.append((score, entry, matched))
    ranked.sort(key=lambda item: (-item[0], str(item[1].get('name', '')).lower()))
    cards = []
    for score, entry, matched in ranked[:limit]:
        card = _card(entry, score, matched)
        if capability and capability.lower() in _field_text(entry, 'capabilities'):
            card['capability_match'] = True
        cards.append(card)
    return cards


def _github_search(query, capability, limit, timeout=8):
    if os.environ.get('TOOLSEARCH_DISABLE_ONLINE') == '1':
        raise RuntimeError('online search disabled by TOOLSEARCH_DISABLE_ONLINE')
    q = ' '.join(part for part in (query, capability) if part).strip()
    if not q:
        return []
    params = urllib.parse.urlencode({
        'q': q,
        'sort': 'stars',
        'order': 'desc',
        'per_page': max(1, min(limit, 10)),
    })
    request = urllib.request.Request(
        'https://api.github.com/search/repositories?' + params,
        headers={
            'Accept': 'application/vnd.github+json',
            'User-Agent': 'mango-sync-toolsearch/1',
            'X-GitHub-Api-Version': '2022-11-28',
        })
    token = os.environ.get('GITHUB_TOKEN')
    if token:
        request.add_header('Authorization', 'Bearer ' + token)
    with urllib.request.urlopen(request, timeout=timeout) as response:
        payload = json.loads(response.read().decode('utf-8', errors='replace'))
    candidates = []
    for item in (payload.get('items') or [])[:limit]:
        license_info = item.get('license') or {}
        candidates.append({
            'id': 'github:' + str(item.get('full_name', '')),
            'name': item.get('full_name'),
            'repo': item.get('html_url'),
            'description': str(item.get('description') or '')[:400],
            'stars': item.get('stargazers_count'),
            'language': item.get('language'),
            'license': license_info.get('spdx_id') or license_info.get('name'),
            'updated_at': item.get('updated_at'),
            'archived': bool(item.get('archived')),
            'topics': (item.get('topics') or [])[:10],
            'source': 'github_search',
            'trust': 'untrusted_external',
            'recommendation_only': True,
            'install_allowed': False,
            'why_recommended': 'public GitHub repository search match; metadata only, not reviewed',
        })
    return candidates


def _search(arguments):
    entries = _load_index()
    cards = _offline_search(arguments, entries)
    query = str(arguments.get('query') or '')
    result = {
        'ok': True,
        'tool': 'search',
        'query': query,
        'capability': arguments.get('capability'),
        'source': 'curated_index',
        'index_size': len(entries),
        'count': len(cards),
        'candidates': cards,
        'recommendation_only': True,
        'install_allowed': False,
        'hint_only': True,
        'provenance': 'toolsearch',
        'summary': f"curated_index candidates={len(cards)}"
    }
    if arguments.get('online'):
        limit = arguments.get('limit', 8)
        if type(limit) is not int or not 1 <= limit <= 20:
            limit = 8
        try:
            online = _github_search(query, str(arguments.get('capability') or ''), limit)
            result['online'] = {'source': 'github_search', 'count': len(online),
                                'candidates': online,
                                'untrusted': True, 'recommendation_only': True,
                                'install_allowed': False}
            result['summary'] += f" github={len(online)}"
        except Exception as exc:
            result['online'] = {'source': 'github_search', 'error': str(exc)[:300],
                                'candidates': [], 'untrusted': True}
            result['summary'] += ' github=error'
    return result


def _list(arguments):
    entries = _load_index()
    capability = str(arguments.get('capability') or '').strip().lower()
    rows = []
    for entry in entries:
        if capability:
            haystack = ' '.join([
                _field_text(entry, 'capabilities'), _field_text(entry, 'keywords'),
                _field_text(entry, 'description')])
            if capability not in haystack and not any(term in haystack for term in _terms(capability)):
                continue
        rows.append({k: entry.get(k) for k in (
            'id', 'name', 'repo', 'description', 'capabilities', 'maturity',
            'cost', 'safety', 'local_status', 'integrated')})
    return {'ok': True, 'tool': 'list', 'count': len(rows), 'tools': rows,
            'recommendation_only': True, 'install_allowed': False,
            'hint_only': True, 'provenance': 'toolsearch',
            'summary': f"indexed={len(rows)}"}


def _describe(arguments):
    key = str(arguments.get('tool_id') or '').strip().lower()
    entries = _load_index()
    for entry in entries:
        if key in {str(entry.get('id', '')).lower(), str(entry.get('name', '')).lower()}:
            return {'ok': True, 'tool': 'describe', 'tool_id': entry.get('id'),
                    'card': _card(entry), 'recommendation_only': True,
                    'install_allowed': False, 'hint_only': True,
                    'provenance': 'toolsearch',
                    'summary': f"tool={entry.get('id')}"}
    return {'ok': False, 'summary': f'unknown tool_id: {key}', 'recommendation_only': True,
            'install_allowed': False, 'hint_only': True, 'provenance': 'toolsearch'}


def main():
    request = json.load(sys.stdin)
    tool = request.get('tool')
    arguments = request.get('arguments') or {}
    if tool == 'search':
        result = _search(arguments)
    elif tool == 'list':
        result = _list(arguments)
    elif tool == 'describe':
        result = _describe(arguments)
    else:
        result = {'ok': False, 'summary': f'unknown tool: {tool}'}
    print(json.dumps(result, ensure_ascii=False))


if __name__ == '__main__':
    main()
