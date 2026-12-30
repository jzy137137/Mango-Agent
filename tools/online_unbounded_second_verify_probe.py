"""Second strict verifier on online unbounded evidence-card results (2026-12-30)."""
from __future__ import annotations
import json, sys, time
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT)); sys.path.insert(0, str(ROOT / 'tools'))
import agent
from agent_layer import analysis_tools
import local_nudged_loop_probe as P

SYSTEM = agent.SECOND_VERIFY_SYSTEM.replace(
    'the brief shows either an unbounded copy/parse into a buffer or destination capacity plus a reason the write can exceed it; if capacity/length is genuinely unclear, use verified=false',
    'the evidence card shows unbounded_sink=true (strcpy/strcat/gets, sprintf %s, sscanf %s) or capacity_known=true plus a reason the write can exceed it; capacity_bytes=null alone is NOT a reason to reject when unbounded_sink=true; use verified=false only if source->sink/helper or overflow evidence is genuinely missing')

def main():
    rec = json.loads((ROOT/'bench/ac20-local-nudged-loop-probe-online-unbounded-all30-20261230.json').read_text(encoding='utf-8'))
    base = json.loads((ROOT/'bench/accuracy-blind-ranked-ac20-full-static20261227.json').read_text(encoding='utf-8')) if False else json.loads((ROOT/'bench/accuracy-blind-ranked-ac20-brief-full-static20261227.json').read_text(encoding='utf-8'))
    by = {r['name']: r for r in base['runs'] if not r.get('prefiltered')}
    cfg = json.loads((ROOT/'config.ghidra.ac20.json').read_text(encoding='utf-8-sig'))
    ida = agent.create_ida(cfg)
    rows = []
    for p in rec['rows']:
        if p.get('status') != 'supported':
            continue
        r = by[p['name']]; s = json.loads((Path(r['run_dir'])/'state.json').read_text(encoding='utf-8'))
        ev = next((e for e in s.get('evidence', []) if e.get('tool') == 'case_brief'), {})
        brief = (ev.get('result') or {}).get('brief') or {}
        card = P.compact_evidence(ida, p['name'], r['address'], brief)
        messages = [{'role': 'system', 'content': SYSTEM},
                    {'role': 'user', 'content': json.dumps({'candidate': p['name'], 'evidence_card': card}, ensure_ascii=False)}]
        t = time.time()
        try:
            raw = agent.model_request(cfg, messages, temperature=0.0, max_tokens=700)
            usage = agent.LAST_MODEL_USAGE or {}
            try: dec = json.loads(raw)
            except Exception:
                a, b = raw.find('{'), raw.rfind('}'); dec = json.loads(raw[a:b+1]) if a >= 0 and b > a else {}
            err = None
        except Exception as exc:  # noqa: BLE001
            dec = {}; usage = {}; err = type(exc).__name__ + ': ' + str(exc)[:200]
        row = {'name': p['name'], 'truth': bool(p['truth']), 'confidence': p.get('confidence'),
               'verified': dec.get('verified'), 'reason': str(dec.get('reason') or '')[:500],
               'missing': dec.get('missing'), 'usage': usage, 'seconds': round(time.time()-t, 2), 'error': err}
        rows.append(row)
        print(json.dumps({k: row[k] for k in ('name', 'truth', 'confidence', 'verified', 'error')}, ensure_ascii=False), flush=True)
    summary = {'n': len(rows), 'truth_n': sum(x['truth'] for x in rows), 'non_n': sum(not x['truth'] for x in rows),
               'truth_verified': sum(x['verified'] is True for x in rows if x['truth']),
               'non_verified': sum(x['verified'] is True for x in rows if not x['truth']),
               'truth_rejected': [x['name'] for x in rows if x['truth'] and x['verified'] is not True],
               'non_rejected': [x['name'] for x in rows if not x['truth'] and x['verified'] is not True],
               'tokens': sum(int((x['usage'] or {}).get('total_tokens') or 0) for x in rows),
               'seconds': round(sum(x['seconds'] for x in rows), 1),
               'errors': [x['name'] for x in rows if x['error']]}
    (ROOT/'bench/ac20-online-unbounded-second-verify-20261230.json').write_text(json.dumps({'schema': 'online-unbounded-second-verify/1', 'summary': summary, 'rows': rows}, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
    print(json.dumps(summary, ensure_ascii=False, indent=2))

if __name__ == '__main__':
    main()
