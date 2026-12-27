"""Local 7B brief-verifier probe (no online API).

Ask the local llama.cpp model to make the SAME one-shot supported/insufficient
decision as A+ uses, from the already-built case_brief (short prompt, no tool
loop). Compare with online A+ first verdict and truth.
"""
from __future__ import annotations

import json
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import agent  # noqa: E402

CASES = ['GetParentControlInfo', 'formSetFirewallCfg', 'fromSetWirelessRepeat',
         'formSetPPTPServer', 'R7WebsSecurityHandler', 'formWifiBasicSet',
         'FUN_0048c1d8', 'formSetDeviceName']


def ask_local(base, model, brief, timeout=180):
    payload = {
        'model': model,
        'messages': [{'role': 'system', 'content': agent.CASE_BRIEF_SYSTEM},
                     {'role': 'user', 'content': json.dumps(brief, ensure_ascii=False)}],
        'temperature': 0.0, 'max_tokens': 1024,
        'response_format': {'type': 'json_object'},
    }
    req = urllib.request.Request(base.rstrip('/') + '/chat/completions',
                                 data=json.dumps(payload).encode('utf-8'),
                                 headers={'Content-Type': 'application/json'})
    t = time.time()
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        out = json.loads(resp.read().decode('utf-8'))
    content = out['choices'][0]['message']['content']
    usage = out.get('usage') or {}
    try:
        dec = json.loads(content)
    except Exception:
        s, e = content.find('{'), content.rfind('}')
        dec = json.loads(content[s:e + 1]) if s >= 0 and e > s else {'status': 'parse_error', 'summary': content[:300]}
    return dec, usage, round(time.time() - t, 2)


def main():
    all_cases = '--all' in sys.argv
    rec = json.loads((ROOT / 'bench/accuracy-blind-ranked-ac20-brief-full-static20261227.json').read_text(encoding='utf-8'))
    local_cfg = json.loads((ROOT / 'config.ghidra.ac20.local7b.json').read_text(encoding='utf-8-sig'))
    base, model = local_cfg['llm_base_url'], local_cfg['llm_model']
    byname = {r['name']: r for r in rec['runs']}
    selected_names = ([r['name'] for r in rec['runs'] if not r.get('prefiltered')]
                      if all_cases else CASES)
    rows = []
    for name in selected_names:
        r = byname[name]
        state = json.loads((Path(r['run_dir']) / 'state.json').read_text(encoding='utf-8'))
        ev = next((e for e in state.get('evidence', []) if e.get('tool') == 'case_brief'), {})
        brief = (ev.get('result') or {}).get('brief') or {}
        online = (state.get('case_brief') or {}).get('verdict') or {}
        try:
            dec, usage, sec = ask_local(base, model, brief)
            local_status = dec.get('status'); err = None
        except Exception as exc:  # noqa: BLE001
            dec = {}; usage = {}; sec = 0; local_status = 'local_error'; err = type(exc).__name__ + ': ' + str(exc)[:200]
        row = {
            'name': name, 'truth': bool(r.get('truth')),
            'online_status': online.get('status'), 'online_conf': online.get('confidence'),
            'local_status': local_status, 'local_conf': dec.get('confidence'),
            'local_summary': str(dec.get('summary') or '')[:500],
            'local_missing': dec.get('missing_evidence'), 'error': err,
            'usage': usage, 'seconds': sec,
            'brief_chars': len(json.dumps(brief, ensure_ascii=False)),
            'agree_online': local_status == online.get('status'),
        }
        rows.append(row)
        print(json.dumps({k: row[k] for k in ('name', 'truth', 'online_status', 'local_status', 'local_conf', 'seconds', 'agree_online')}, ensure_ascii=False), flush=True)
    truth = [x for x in rows if x['truth']]; non = [x for x in rows if not x['truth']]
    summary = {
        'n': len(rows), 'truth_n': len(truth), 'non_truth_n': len(non),
        'local_truth_supported': sum(x['local_status'] == 'supported' for x in truth),
        'local_non_truth_supported': sum(x['local_status'] == 'supported' for x in non),
        'local_agree_online': sum(x['agree_online'] for x in rows),
        'online_truth_supported': sum(x['online_status'] == 'supported' for x in truth),
        'online_non_truth_supported': sum(x['online_status'] == 'supported' for x in non),
        'local_supported_names': [x['name'] for x in rows if x['local_status'] == 'supported'],
        'local_errors': [x['name'] for x in rows if x['error']],
        'seconds': round(sum(x['seconds'] for x in rows), 1),
        'mean_seconds': round(sum(x['seconds'] for x in rows) / len(rows), 2),
        'local_tokens': sum(int((x['usage'] or {}).get('total_tokens') or 0) for x in rows),
    }
    out_name = 'ac20-local-brief-verifier-probe-all30-20261227.json' if all_cases else 'ac20-local-brief-verifier-probe-20261227.json'
    (ROOT / 'bench' / out_name).write_text(
        json.dumps({'schema': 'local-brief-verifier-probe/1', 'summary': summary, 'rows': rows}, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
