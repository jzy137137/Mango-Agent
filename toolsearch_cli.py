"""Standalone CLI and JSON/Markdown report for read-only tool discovery (v2)."""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

from plugin_system import PluginRegistry

ROOT = Path(__file__).resolve().parent
SOURCES = ('github', 'web')


def _validate_args(args):
    limit = getattr(args, 'limit', 8)
    if type(limit) is not int or not 1 <= limit <= 20:
        raise ValueError('--limit must be 1..20')
    max_queries = getattr(args, 'max_queries', 1)
    if type(max_queries) is not int or not 1 <= max_queries <= 3:
        raise ValueError('--max-queries must be 1..3')
    cards = getattr(args, 'cards', 0)
    if type(cards) is not int or not 0 <= cards <= 5:
        raise ValueError('--cards must be 0..5')
    if getattr(args, 'local_model', False) and cards < 1:
        raise ValueError('--local-model requires --cards >= 1')
    sources = []
    if getattr(args, 'online', False):
        raw = getattr(args, 'sources', None) or 'github,web'
        for part in str(raw).split(','):
            part = part.strip().lower()
            if not part:
                continue
            if part not in SOURCES:
                raise ValueError('unsupported source: ' + part)
            if part not in sources:
                sources.append(part)
        if not sources:
            sources = list(SOURCES)
    return limit, max_queries, sources, cards


def render_markdown(result):
    lines = []
    query = str(result.get('query') or '')
    capability = result.get('capability')
    lines.append('# 外部工具检索报告')
    lines.append('')
    lines.append(f'- 查询：`{query}`')
    if capability:
        lines.append(f'- 能力：`{capability}`')
    lines.append(f"- 离线索引：{result.get('index_size', 0)} 个工具")
    if result.get('offline_mode'):
        lines.append('- 模式：offline（禁止联网；模型/检索/抓取仅允许本机）')
    lines.append('')
    lines.append('> 仅作工具发现线索：`recommendation_only=true`、`install_allowed=false`、外部内容不可信；不下载、不安装、不执行，也不作为漏洞证据。')
    lines.append('')
    lines.append('## 一、离线索引命中')
    lines.append('')
    cards = result.get('candidates') or []
    if cards:
        lines.append('| 工具 | 能力 | 为什么推荐 |')
        lines.append('|---|---|---|')
        for card in cards:
            caps = ', '.join(card.get('capabilities') or []) or '—'
            why = str(card.get('why_recommended') or '').replace('|', '/')
            lines.append(f"| {card.get('name')} | {caps} | {why} |")
    else:
        lines.append('（无离线命中）')
    online = result.get('online')
    if online:
        stats = online.get('stats') or {}
        lines.append('')
        lines.append('## 二、联网检索统计')
        lines.append('')
        lines.append(f"- 来源：{', '.join(online.get('sources') or [])}")
        lines.append(f"- 每个来源的最多查询数：{online.get('max_queries', 1)}")
        lines.append(f"- 短查询：`{json.dumps(online.get('queries') or {}, ensure_ascii=False)}`")
        lines.append(
            f"- 请求：web={stats.get('web_requests', 0)} 次（计费 {stats.get('web_billable_requests', 0)} 次），"
            f"github={stats.get('github_requests', 0)} 次；缓存命中 web={stats.get('web_cache_hits', 0)}、"
            f"github={stats.get('github_cache_hits', 0)}")
        lines.append(f"- 预估费用：约 ¥{stats.get('estimated_cost_cny', 0)}")
        filtered = online.get('filtered_out') or {}
        if filtered:
            reasons = filtered.get('reasons') or {}
            detail = ('（' + ', '.join(f'{key}={value}' for key, value in reasons.items()) + '）'
                      if reasons else '')
            lines.append(f"- 过滤：{filtered.get('count', 0)} 条{detail}")
        for source, block in (online.get('per_source') or {}).items():
            if block.get('error'):
                lines.append(f"- {source}：error（{str(block['error'])[:160]}）")
        lines.append('')
        new = online.get('new_candidates') or []
        lines.append(f'## 三、新候选（索引外，{len(new)} 个）')
        lines.append('')
        if new:
            lines.append('| 名称 | 来源 | 链接 | 证据 | 说明 |')
            lines.append('|---|---|---|---|---|')
            for item in new[:15]:
                name = str(item.get('name') or '').replace('|', '/')
                link = str(item.get('repo') or item.get('url') or '')
                source = ','.join(item.get('sources') or [item.get('source') or ''])
                if item.get('stars') is not None:
                    evidence = f"{item.get('stars')}★ · {item.get('language') or '—'} · {item.get('updated_at') or '—'}"
                    evidence = evidence.replace('|', '/')
                else:
                    evidence = f"authority={item.get('authority')} · rerank={item.get('rerank_score')}"
                desc = str(item.get('description') or '')[:120].replace('|', ' ').replace('\n', ' ')
                lines.append(f"| {name} | {source} | {link} | {evidence} | {desc} |")
        else:
            lines.append('（没有发现索引外候选）')
        known = online.get('known_in_index') or []
        lines.append('')
        lines.append(f'## 四、联网命中的已收录工具（{len(known)} 个）')
        lines.append('')
        if known:
            for item in known[:15]:
                lines.append(f"- {item.get('index_id') or item.get('name')}：{','.join(item.get('sources') or [])}（{item.get('repo') or item.get('url') or ''}）")
        else:
            lines.append('（无）')
    capability_cards = result.get('cards') or []
    if capability_cards:
        card_stats = result.get('cards_stats') or {}
        lines.append('')
        lines.append(f'## 五、能力卡（{len(capability_cards)} 张）')
        lines.append('')
        lines.append(
            f"- 统计：fetch 请求 {card_stats.get('fetch_requests', 0)} 次（计费），"
            f"页面缓存命中 {card_stats.get('fetch_cache_hits', 0)}，"
            f"卡缓存命中 {card_stats.get('card_cache_hits', 0)}；"
            f"预估费用约 ¥{card_stats.get('estimated_cost_cny', 0)}")
        for card in capability_cards:
            lines.append('')
            lines.append(f"### {card.get('name')}")
            lines.append(f"- 链接：{card.get('source_url') or card.get('url') or ''}")
            lines.append(f"- 摘要（{card.get('summary_method', 'rule')}）：{card.get('summary') or card.get('error', '')}")
            if card.get('capabilities'):
                lines.append('- 能力标签：' + ', '.join(card['capabilities']))
            lines.append('- 许可证猜测：' + str(card.get('license_guess') or 'unknown'))
            if card.get('caveats'):
                lines.append('- 注意：' + '；'.join(str(item) for item in card['caveats']))
            if card.get('error'):
                lines.append('- 错误：' + str(card['error']))
    lines.append('')
    lines.append('---')
    lines.append('详细结构化结果见同目录 `tool-discovery.json`；联网结果仅作线索，接入前需要人工确认、沙箱验证。')
    return '\n'.join(lines) + '\n'


def run(args):
    limit, max_queries, sources, cards = _validate_args(args)
    online = bool(getattr(args, 'online', False))
    local_model = bool(getattr(args, 'local_model', False))
    config_path = getattr(args, 'config', None)
    offline = bool(getattr(args, 'offline', False))
    if config_path:
        try:
            cfg = json.loads(Path(config_path).read_text(encoding='utf-8-sig'))
            if isinstance(cfg, dict) and (cfg.get('offline_mode') or cfg.get('offline_tools')):
                offline = True
        except Exception:
            pass
    if offline and online:
        raise ValueError('offline mode: --online is disabled')
    payload = {'query': args.query, 'limit': limit}
    capability = getattr(args, 'capability', None)
    if capability:
        payload['capability'] = capability
    if online:
        payload['online'] = True
        payload['sources'] = ','.join(sources)
        payload['max_queries'] = max_queries
    env_keys = ('TOOLSEARCH_NO_CACHE', 'TOOLSEARCH_DISABLE_ONLINE', 'TOOLSEARCH_CONFIG',
                'TOOLSEARCH_OFFLINE')
    saved = {key: os.environ.get(key) for key in env_keys}
    try:
        if getattr(args, 'no_cache', False):
            os.environ['TOOLSEARCH_NO_CACHE'] = '1'
        if offline:
            os.environ['TOOLSEARCH_DISABLE_ONLINE'] = '1'
            os.environ['TOOLSEARCH_OFFLINE'] = '1'
        if config_path:
            os.environ['TOOLSEARCH_CONFIG'] = str(Path(config_path).resolve())
        registry = PluginRegistry()
        if 'plugin.toolsearch.search' not in registry.tools:
            raise RuntimeError('toolsearch plugin is not installed or failed to load')
        result = registry.execute('plugin.toolsearch.search', payload)['result']
        result['offline_mode'] = bool(offline)
        if cards:
            online_block = result.get('online') or {}
            if offline:
                pool = (result.get('candidates') or [])[:cards]
            else:
                pool = (online_block.get('new_candidates') or online_block.get('candidates')
                        or result.get('candidates') or [])[:cards]
            card_payload = {
                'candidates': [{'name': item.get('name'), 'repo': item.get('repo'),
                                'url': item.get('url'), 'id': item.get('id')} for item in pool],
                'limit': cards,
                'use_local_model': local_model and not offline,
            }
            card_result = registry.execute('plugin.toolsearch.cards', card_payload)['result']
            result['cards'] = card_result.get('cards') or []
            result['cards_stats'] = card_result.get('stats') or {}
            result['summary'] += f" cards={len(result['cards'])}"
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
    stamp = time.strftime('%Y%m%d-%H%M%S')
    out = Path(getattr(args, 'out', None) or (ROOT / 'runs' / ('tool-search-' + stamp))).resolve()
    out.mkdir(parents=True, exist_ok=True)
    (out / 'tool-discovery.json').write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding='utf-8')
    (out / 'tool-discovery.md').write_text(render_markdown(result), encoding='utf-8')
    print(json.dumps({
        'query': result.get('query'),
        'summary': result.get('summary'),
        'new_candidates': len((result.get('online') or {}).get('new_candidates') or []),
        'stats': (result.get('online') or {}).get('stats'),
        'cards': len(result.get('cards') or []),
        'cards_stats': result.get('cards_stats'),
        'offline_mode': bool(result.get('offline_mode')),
        'out': str(out),
    }, ensure_ascii=False))
    return result
