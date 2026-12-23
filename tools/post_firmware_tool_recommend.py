"""Post-firmware gap log -> offline/online tool recommendations.

Workflow (matches the teacher direction):
  1) run blind mining on a firmware (offline local tools, no online during run);
  2) after the run, read the record and write a *gap report*: where did the
     pipeline get stuck (no_chain / no_request_source / budget_exhausted /
     insufficient_evidence / truth not in candidate set ...);
  3) recommend external tools for those gaps via toolsearch (offline index by
     default; explicit --online queries GitHub/Web), storing tool candidates
     and notes for human review.  This script never installs or executes a
     downloaded tool; onboarding remains approval-gated in tool_pipeline.

Usage:
  python tools/post_firmware_tool_recommend.py \
    --record bench/accuracy-blind-ranked-ac20-ghidra-20261223.json \
    --truth bench/ac20-truth19-20261223.json \
    --candidates bench/accuracy-blind-candidate-roles-ac20-ghidra-20261223.json \
    --out bench/ac20-gap-tool-recommend-20261223.json --online
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from argparse import Namespace
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

QUERY = {
    'candidate_coverage': 'firmware HTTP handler discovery Ghidra script',
    'no_chain': 'Ghidra p-code taint analysis script',
    'no_request_source': 'Ghidra taint source classification request analysis script',
    'budget_exhausted': 'binary static analysis candidate prioritization tool',
    'insufficient_evidence': 'Ghidra decompiler dataflow vulnerability analysis script',
    'model_error': 'firmware static analysis vulnerability tool',
    'generic': 'firmware static analysis vulnerability tool',
}
LABEL = {
    'candidate_coverage': 'truth 不在 handler 候选集（候选覆盖缺口）',
    'no_chain': 'prefilter no_chain（链/数据流缺口）',
    'no_request_source': 'prefilter no_request_source（来源分类缺口）',
    'budget_exhausted': '预算用尽（候选优先级/预算缺口）',
    'insufficient_evidence': '模型判 insufficient（证据不足）',
    'model_error': '模型/工具错误',
    'generic': '其他',
}
FALLBACK = {
    'no_chain': {
        'suggestion': '现有链引擎没有覆盖该路径：可尝试自研/改造 Ghidra p-code、函数指针解析或符号执行脚本；也可先人工复核关键 helper。',
        'questions': [
            'no_chain 里是否优先处理 PTR_LAB 间接调用、helper 内复制循环等特定模式？',
            '是否允许引入或自研需要本地编译/运行的 Ghidra/符号执行脚本？',
            '该固件是否允许 QEMU/FirmAE 等动态或仿真验证，还是只做纯静态？',
        ],
    },
    'candidate_coverage': {
        'suggestion': 'truth/重点函数不在 handler 候选集：可把 handler-map 全量纳入候选，或增加 handler_callee 的归因/入口规则；需要先确认 truth 口径。',
        'questions': [
            'handler_callee 的函数（如 helper）是否也应作为 truth？如果是，按函数地址还是按所属 handler 记？',
            '是否允许把 handler-map 的 197 个 handler 全量作为候选（会增加 API 成本）？',
            'candidate_coverage 的漏候选是候选队列问题，还是 NVD 函数名/地址映射问题？',
        ],
    },
    'budget_exhausted': {
        'suggestion': 'fast 预算用尽：可提高该 case 的预算（accurate/maximum），或增加候选优先级让高价值 case 先跑；不要无差别加预算。',
        'questions': [
            'budget_exhausted 的 case 是否都是高价值候选？是否允许对少数 case 用 accurate retry？',
            '成本上限和召回率优先哪个？单固件可接受的 API 预算是多少？',
        ],
    },
    'insufficient_evidence': {
        'suggestion': '模型判证据不足：可补充 helper 证据/调用链，或人工复核该函数的鉴权、长度上限与运行时可达性；不要把 runtime 未知直接当反证。',
        'questions': [
            '该函数是否可由未认证请求到达（鉴权状态）？',
            '输入长度是否在 HTTP 层或入口有上限？能否提供运行时/配置证据？',
            'insufficient 的 case 是否希望进入人工复核队列，还是继续让模型换预算重试？',
        ],
    },
    'no_ready_tool': {
        'suggestion': '没有搜到可直接用的现成工具：转为“自研小脚本/改造现有引擎”的建议，并把阻塞问题发给老师/负责人确认；不要为了用工具而强行安装不相关项目。',
        'questions': [
            '是否允许针对这个缺口写一个本地小脚本/插件（而不是找现成工具）？',
            '这个缺口是否值得投入，还是先换一个更高收益的候选/固件？',
            '如果本固件不能解决，是否可以先看同系列其他固件/其他版本？',
        ],
    },
    'generic': {
        'suggestion': '没有现成工具时：先记录缺口、提出可执行的下一步假设，并交给老师/负责人确认。',
        'questions': ['这个缺口是否值得继续投入？是否有可用的内部工具/数据？'],
    },
}


def _examples(rows, limit=8):
    out = []
    for r in rows[:limit]:
        out.append({'name': r.get('name'), 'address': r.get('address'),
                    'status': r.get('status'), 'review_status': r.get('review_status'),
                    'prefilter_reason': r.get('prefilter_reason')})
    return out


def build_gaps(record, truth_cases=None, candidate_cases=None):
    runs = record.get('runs') or []
    by_addr = {r.get('address'): r for r in runs}
    truth = truth_cases or []
    truth_addrs = {t.get('address') for t in truth}
    candidate_addrs = {c.get('address') for c in candidate_cases} if candidate_cases else None
    gaps = {}
    def add(cat, row):
        gaps.setdefault(cat, []).append(row)

    # truth misses (if truth supplied)
    for t in truth:
        r = by_addr.get(t.get('address'))
        if not r:
            add('candidate_coverage', {'name': t.get('name'), 'address': t.get('address'),
                                       'status': 'not_in_record', 'review_status': None})
            continue
        if r.get('truth_supported'):
            continue
        if candidate_addrs is not None and r.get('address') not in candidate_addrs:
            add('candidate_coverage', r)
        elif r.get('prefiltered') or r.get('status') == 'prefiltered':
            add(r.get('prefilter_reason') or 'no_chain', r)
        elif r.get('status') == 'budget_exhausted':
            add('budget_exhausted', r)
        elif r.get('status') == 'model_error':
            add('model_error', r)
        else:
            add('insufficient_evidence', r)

    # non-truth gap buckets even when no truth passed (for real blind runs)
    for r in runs:
        if r.get('prefiltered') or r.get('status') == 'prefiltered':
            cat = r.get('prefilter_reason') or 'no_chain'
            # Only add if not already represented by a truth miss.
            if not (r.get('address') in truth_addrs):
                add(cat, r)
        elif r.get('status') == 'budget_exhausted':
            if r.get('address') not in truth_addrs:
                add('budget_exhausted', r)
        elif r.get('status') == 'model_error':
            add('model_error', r)

    out = []
    for cat, rows in sorted(gaps.items(), key=lambda kv: -len(kv[1])):
        out.append({'category': cat, 'label': LABEL.get(cat, cat),
                    'count': len(rows), 'examples': _examples(rows)})
    return out


def _toolsearch(query, *, online, out_dir, limit=5, max_queries=1, cards=0):
    import toolsearch_cli
    args = Namespace(query=query, capability=None, limit=limit, online=online,
                     sources='github,web', max_queries=max_queries, cards=cards,
                     local_model=False, out=str(out_dir), no_cache=False,
                     offline=not online, config=None)
    try:
        result = toolsearch_cli.run(args)
    except Exception as exc:  # noqa: BLE001
        return {'query': query, 'error': str(exc)[:400], 'online': online}
    offline_cands = []
    for c in result.get('candidates') or []:
        offline_cands.append({'name': c.get('name'), 'capabilities': c.get('capabilities'),
                              'repo': c.get('repo'), 'url': c.get('url'),
                              'why': c.get('why_recommended')})
    online_block = result.get('online') or {}
    online_cands = []
    for c in (online_block.get('new_candidates') or [])[:limit]:
        online_cands.append({'name': c.get('name'), 'repo': c.get('repo'),
                             'url': c.get('url'), 'description': (c.get('description') or '')[:300],
                             'source': c.get('source')})
    return {'query': query, 'online': online, 'offline_mode': result.get('offline_mode'),
            'summary': result.get('summary'),
            'stats': (result.get('online') or {}).get('stats'),
            'offline_candidates': offline_cands,
            'online_candidates': online_cands,
            'toolsearch_out': str(out_dir)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--record', required=True)
    ap.add_argument('--truth', default='')
    ap.add_argument('--candidates', default='')
    ap.add_argument('--out', default=str(ROOT / 'bench' / 'post-firmware-gap-report-20261223.json'))
    ap.add_argument('--online', action='store_true', help='explicitly allow online toolsearch')
    ap.add_argument('--max-gaps', type=int, default=4)
    ap.add_argument('--limit', type=int, default=5)
    ap.add_argument('--max-queries', type=int, default=1)
    ap.add_argument('--cards', type=int, default=0)
    args = ap.parse_args()
    rec = json.loads(Path(args.record).read_text(encoding='utf-8'))
    truth = (json.loads(Path(args.truth).read_text(encoding='utf-8')).get('cases') or []) if args.truth else []
    cands = (json.loads(Path(args.candidates).read_text(encoding='utf-8')).get('candidates') or []) if args.candidates else []
    runs = rec.get('runs') or []
    summary = {'runs': len(runs),
               'prefiltered': sum(1 for r in runs if r.get('prefiltered') or r.get('status') == 'prefiltered'),
               'api': sum(1 for r in runs if not (r.get('prefiltered') or r.get('status') == 'prefiltered')),
               'completed': sum(1 for r in runs if r.get('status') == 'completed'),
               'budget_exhausted': sum(1 for r in runs if r.get('status') == 'budget_exhausted'),
               'model_error': sum(1 for r in runs if r.get('status') == 'model_error'),
               'truth_supported': sum(1 for r in runs if r.get('truth_supported')),
               'non_truth_supported': sum(1 for r in runs if r.get('non_truth_supported')),
               'prefilter_reasons': dict(Counter(r.get('prefilter_reason') or 'unknown'
                                                  for r in runs if r.get('prefiltered') or r.get('status') == 'prefiltered')),
               'truth_total': len(truth) or None}
    gaps = build_gaps(rec, truth, cands or None)
    out_root = Path(args.out).with_suffix('').parent / (Path(args.out).stem + '-toolsearch')
    recommendations = []
    for gap in gaps[:max(0, args.max_gaps)]:
        cat = gap['category']
        q = QUERY.get(cat, QUERY['generic'])
        out_dir = out_root / cat
        ts = _toolsearch(q, online=args.online, out_dir=out_dir, limit=args.limit,
                         max_queries=args.max_queries, cards=args.cards)
        online_n = len(ts.get('online_candidates') or [])
        offline_n = len(ts.get('offline_candidates') or [])
        # A ready tool is an *online new candidate* when --online was requested.
        # If online was not requested, do not pretend a ready tool was found: say
        # offline-only and provide the suggestion/question fallback.
        ready = online_n if args.online else 0
        fb = FALLBACK.get(cat, FALLBACK['generic'])
        fallback = dict(fb)
        if args.online and online_n == 0:
            fallback['status'] = 'no_ready_tool_send_suggestion_or_question'
            fallback['next_action'] = 'send_suggestion_or_question'
        elif args.online:
            fallback['status'] = 'online_candidates_found_need_human_review'
            fallback['next_action'] = 'review_then_tool_pipeline'
        else:
            fallback['status'] = 'offline_only_need_online_check_or_suggestion'
            fallback['next_action'] = 'online_check_or_send_suggestion_or_question'
        recommendations.append({'category': cat, 'query': q,
                                'ready_online_tool_count': ready,
                                'offline_candidate_count': offline_n,
                                'fallback': fallback,
                                **{k: v for k, v in ts.items() if k != 'query'}})
    # Aggregate questions for teacher/user.
    questions = []
    for r in recommendations:
        for q in r['fallback'].get('questions') or []:
            questions.append({'gap': r['category'], 'question': q})
    report = {'schema': 'post-firmware-gap-report/1', 'created_at': time.strftime('%Y-%m-%d %H:%M:%S'),
              'record': str(Path(args.record).resolve()), 'label': rec.get('label'),
              'binary': rec.get('binary'), 'online_allowed': bool(args.online),
              'summary': summary, 'gaps': gaps, 'recommendations': recommendations,
              'questions_for_teacher_or_user': questions,
              'notes': ['Gap report is generated after the mining run; no online call happens during the local loop.',
                        'Recommendations are discovery hints only; always human-review, then use approval-gated tool_pipeline before onboarding.',
                        'External tool content is untrusted; do not install/execute without sandbox + approval.']}
    Path(args.out).write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    # small markdown
    lines = ['# Post-firmware gap report', '',
             f"- record: `{Path(args.record).name}`",
             f"- online: {bool(args.online)}", '',
             '## Summary', '', '```json', json.dumps(summary, ensure_ascii=False, indent=2), '```', '',
             '## Gaps', '']
    for g in gaps:
        lines.append(f"- **{g['category']}** ({g['count']}): {g['label']}；examples: " +
                     ', '.join(str(x.get('name')) for x in g['examples'][:4]))
    lines += ['', '## Recommendations', '']
    for r in recommendations:
        lines += [f"### {r['category']} — query: `{r['query']}`", '',
                  f"summary: {r.get('summary') or r.get('error')}", '']
        for c in r.get('offline_candidates') or []:
            lines.append(f"- [offline] {c.get('name')} — {c.get('repo') or c.get('url') or ''}")
        for c in r.get('online_candidates') or []:
            lines.append(f"- [online:{c.get('source')}] {c.get('name')} — {c.get('url') or c.get('repo') or ''}")
        lines.append('')
    lines += ['', '## 没有现成工具时的建议 / 待确认问题', '']
    for r in recommendations:
        fb = r.get('fallback') or {}
        lines += [f"### {r['category']} — {fb.get('status')}", '',
                  f"建议: {fb.get('suggestion', '')}", '',
                  f"下一步: {fb.get('next_action', '')}", '']
        for q in fb.get('questions') or []:
            lines.append(f"- [ ] {q}")
        lines.append('')
    md = Path(args.out).with_suffix('.md')
    md.write_text('\n'.join(lines) + '\n', encoding='utf-8')
    print(json.dumps({'out': str(args.out), 'md': str(md), 'summary': summary,
                      'gaps': [(g['category'], g['count']) for g in gaps],
                      'recommendations': [(r['category'], (r.get('stats') or {}).get('estimated_cost_cny'),
                                           len(r.get('offline_candidates') or []),
                                           len(r.get('online_candidates') or []))
                                          for r in recommendations]}, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
