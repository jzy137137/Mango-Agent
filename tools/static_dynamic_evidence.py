"""Static -> dynamic evidence export (prototype, 2026-12-30).

Builds the evidence dynamic actually consumes: endpoint/handler-parent hints,
all request fields/sibling fields, guard hints (delimited sscanf / length / required),
full chains with argument_index/format position/capacity/unbounded, rule/review
recommendations and config-writing paths.  No truth labels are read for evidence;
an explicit target list is supplied by the caller.
"""
from __future__ import annotations
import argparse, json, re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import agent
from agent_layer import analysis_tools as A

FORMAT_INDEX = {'printf': 0, 'vprintf': 0, 'sprintf': 1, 'vsprintf': 1,
                'fprintf': 1, 'syslog': 1, 'snprintf': 2, 'vsnprintf': 2}
EXT_SOURCE_KINDS = {'external_input_candidate', 'request_api', 'request_getter',
                    'external_direct', 'external_indirect', 'external'}


def _call(ida, tool, args):
    if tool in A.TOOLS:
        return A.execute(ida, tool, args)
    return ida.execute(tool, args)


def _unbounded(sink_api, sink_args, snippet):
    api = str(sink_api or '').lower()
    if api in {'strcpy', 'strcat', 'gets'}:
        return True
    if api in {'sprintf', 'vsprintf'}:
        return any('%s' in str(a) for a in (sink_args or [])) or '%s' in str(snippet or '')
    if api == 'sscanf':
        fmt = ' '.join(str(a) for a in (sink_args or []))
        return bool(re.search(r'%(?:\[[^\]]*\]|s)', fmt) and not re.search(r'%\d+(?:\[[^\]]*\]|s)', fmt))
    if api in {'system', 'dosystemcmd', 'popen', 'execl', 'execve', 'execv', 'execlp'}:
        return True
    return False


def _guard_hints(code):
    hints = []
    # delimited sscanf guard shape: "%[^.].%[^.].%[^.].%s"
    for m in re.finditer(r'"([^"]*%\[\^[^\]]+\][^"]*)"', code):
        fmt = m.group(1)
        segs = len(re.findall(r'%\[\^[^\]]+\]', fmt)) + (1 if re.search(r'%s', fmt) else 0)
        seps = re.findall(r'%\[\^([^\]]+)\]', fmt)
        if segs >= 2:
            hints.append({'kind': 'delimited_sscanf', 'segments': segs,
                          'separator': seps[0] if seps else '', 'format': fmt[:160]})
    # length guards / required checks (heuristic lines)
    for line in code.splitlines():
        s = line.strip()
        if '\x00' in s or len(s) > 400:
            s = s.split('\x00')[0].strip()
        if not s or len(s) > 300:
            continue
        if re.search(r'(strlen|strnlen)\s*\([^)]*\)\s*(?:<|>|<=|>=|==)', s) or (
                re.search(r'if\s*\(', s) and re.search(r'(strlen|strnlen)\s*\(', s)):
            hints.append({'kind': 'length_check', 'line': s[:200]})
        elif re.search(r'if\s*\(\s*!\s*\*?\w+', s):
            hints.append({'kind': 'required_field_check', 'line': s[:200]})
    # dedupe
    out = []
    for h in hints:
        key = json.dumps(h, sort_keys=True, ensure_ascii=False)
        if key not in {json.dumps(x, sort_keys=True, ensure_ascii=False) for x in out}:
            out.append(h)
    return out[:12]


def _request_fields(code, chains):
    fields = []
    for m in re.finditer(r'websGetVar\s*\([^,]+,\s*"([^"]+)"', code):
        if m.group(1) not in fields:
            fields.append(m.group(1))
    for c in chains:
        p = (c.get('source') or {}).get('source_param')
        if p and isinstance(p, str) and p not in fields:
            fields.append(p)
    return fields


def _config_fields(code, chains):
    out = []
    for c in chains:
        src = c.get('source') or {}
        if 'config' in str(src.get('kind') or '').lower() or str(src.get('api') or '').lower() == 'getvalue':
            p = src.get('source_param')
            if p and p not in out:
                out.append(p)
    for m in re.finditer(r'GetValue\s*\(\s*"([^"]+)"', code):
        if m.group(1) not in out:
            out.append(m.group(1))
    return out


def _endpoint(ida, address):
    try:
        r = _call(ida, 'map_endpoints', {'address': address})
        eps = r.get('endpoints') or []
        if eps:
            e = eps[0]
            return {'uri': e.get('endpoint') or e.get('uri'), 'method': e.get('method'),
                    'source': 'map_endpoints', 'raw': e}
    except Exception:
        pass
    return None


def _handler_parents(ida, name, address, role):
    parents = []
    via = (role or {}).get('via')
    if via and via != name:
        try:
            meta = _call(ida, 'function_by_name', {'name': via})
            if isinstance(meta, dict) and meta.get('address'):
                r2 = _call(ida, 'entry_role', {'name': via})
                parents.append({'name': via, 'address': meta.get('address'),
                                'role': (r2.get('role') or {}).get('role'),
                                'via': (r2.get('role') or {}).get('via'),
                                'endpoint': _endpoint(ida, meta.get('address')),
                                'relation': 'entry_role.via'})
        except Exception:
            pass
    try:
        for c in (_call(ida, 'callers', {'address': address}) or [])[:6]:
            cn = c.get('name')
            if not cn or cn in {p['name'] for p in parents}:
                continue
            r2 = _call(ida, 'entry_role', {'name': cn})
            if (r2.get('role') or {}).get('role') == 'handler':
                parents.append({'name': cn, 'address': c.get('address'),
                                'role': 'handler', 'endpoint': _endpoint(ida, c.get('address')),
                                'relation': 'caller'})
    except Exception:
        pass
    return parents


def build(ida, name, address):
    f = _call(ida, 'function_at', {'address': address})
    if isinstance(f, dict) and f.get('address'):
        address = f['address']
    code = ''
    try:
        d = _call(ida, 'decompile', {'address': address})
        code = d.get('code', '') if isinstance(d, dict) else str(d)
    except Exception:
        pass
    role_r = _call(ida, 'entry_role', {'name': name})
    role = role_r.get('role') or {}
    old_rule = {}
    try:
        cb = _call(ida, 'case_brief', {'address': address})
        brief = cb.get('brief') or {}
        old_rule = brief.get('rule_gate') or {}
    except Exception:
        brief = {}
    try:
        sr = _call(ida, 'static_rules', {'address': address})
        new_rule = sr.get('rule_gate') or {}
    except Exception:
        new_rule = {}
    chains_r = _call(ida, 'extract_chains', {'address': address})
    chains = chains_r.get('chains') or []
    parents = _handler_parents(ida, name, address, role)
    parent_chains = []
    for p in parents:
        try:
            pc = _call(ida, 'extract_chains', {'address': p['address']})
            parent_chains.extend(pc.get('chains') or [])
        except Exception:
            pass
    all_chains = chains + parent_chains
    # request fields from own function + parent handlers (for helper truth)
    fields = _request_fields(code, chains)
    if not fields:
        fields = _request_fields(code, parent_chains)
    # parent request fields can also matter for helper cases
    parent_fields = _request_fields(code, parent_chains) if parents else []
    req_fields = fields or parent_fields
    cfg_fields = _config_fields(code, all_chains)
    chain_rows = []
    for c in chains:
        src = c.get('source') or {}; sink = c.get('sink') or {}; mw = c.get('memory_write') or {}
        dest = mw.get('destination') if isinstance(mw.get('destination'), dict) else {}
        api = str(sink.get('api') or '')
        args = sink.get('arguments') or []
        chain_rows.append({
            'source': src.get('api'), 'source_kind': src.get('kind'),
            'source_param': src.get('source_param'),
            'sink': api, 'sink_helper': sink.get('helper'), 'via': sink.get('via'),
            'sink_category': sink.get('sink_category'),
            'argument_index': sink.get('argument_index'),
            'is_format_argument': FORMAT_INDEX.get(api.lower()) == sink.get('argument_index'),
            'format_arguments': [str(a)[:120] for a in args[:4]],
            'capacity_bytes': dest.get('capacity_bytes'),
            'destination': dest.get('name'),
            'length_expression': str(mw.get('length_expression') or '')[:100],
            'unbounded_sink': _unbounded(api, args, ''),
            'sink_verified': c.get('sink_verified'),
            'guard_excerpt': str(c.get('guard') or '')[:240],
        })
    source_kind = chain_rows[0]['source_kind'] if chain_rows else None
    source_api = chain_rows[0]['source'] if chain_rows else None
    external = any(str(r.get('source_kind') or '') in EXT_SOURCE_KINDS for r in chain_rows)
    # review candidate: main/legacy review + external + (handler or parent)
    review = False
    reason = ''
    if (new_rule.get('decision') == 'review' or old_rule.get('decision') == 'review') and external:
        review = True
        reason = 'rule review + external request source'
    elif parents:
        review = True
        reason = 'helper with handler parent + external request source'
    # config paths for config-source cases (Tenda config->cmdi)
    config_paths = []
    for key in cfg_fields[:3]:
        try:
            cp = _call(ida, 'config_write_path', {'key': key})
            config_paths.append({'key': key, 'result': cp})
        except Exception as exc:
            config_paths.append({'key': key, 'error': type(exc).__name__})
    endpoint = _endpoint(ida, address) or (parents[0].get('endpoint') if parents else None)
    guard_text = ' '.join(str(c.get('guard') or '') for c in all_chains)
    guard_hints = _guard_hints(code + '\n' + guard_text)
    queue_recommended = bool(
        review or new_rule.get('decision') == 'keep' or old_rule.get('decision') == 'keep'
        or (config_paths and any(str(r.get('sink_category') or '').lower() in {'ci', 'cmdi', 'command_injection'} for r in chain_rows)))
    return {
        'function': name, 'address': address, 'entry_role': role.get('role'),
        'entry_via': role.get('via'), 'endpoint': endpoint,
        'handler_parents': parents,
        'rule_legacy': {k: old_rule.get(k) for k in ('decision', 'confirmed', 'keep_count', 'review_count', 'demoted_count')},
        'rule_main': {k: new_rule.get(k) for k in ('decision', 'confirmed', 'keep_count', 'review_count', 'demoted_count')},
        'review_candidate': review, 'review_reason': reason,
        'request_fields': req_fields,
        'parent_request_fields': parent_fields,
        'config_fields': cfg_fields,
        'guard_hints': guard_hints,
        'chains': chain_rows,
        'parent_chains_count': len(parent_chains),
        'source_kinds': sorted({str(r.get('source_kind')) for r in chain_rows if r.get('source_kind')}),
        'external_source': external,
        'dynamic_queue_recommended': queue_recommended,
        'endpoint_status': 'found' if endpoint else 'missing: needs static route map / dynamic endpoint_for(auto_endpoint) via handler_parents',
        'config_paths': config_paths,
        'note': 'static evidence only; endpoint can be resolved by dynamic endpoint_for via handler_parents/handler map',
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--targets', default=str(ROOT / 'bench/ac20-static-dynamic-targets-20261230.json'))
    ap.add_argument('--out', default=str(ROOT / 'bench/ac20-static-dynamic-evidence-20261230.json'))
    ap.add_argument('--config', default=str(ROOT / 'config.ghidra.ac20.json'))
    args = ap.parse_args()
    cfg = json.loads(Path(args.config).read_text(encoding='utf-8-sig'))
    ida = agent.create_ida(cfg)
    targets = json.loads(Path(args.targets).read_text(encoding='utf-8'))['targets']
    rows = []
    for t in targets:
        name = t['name']; addr = t['address']
        print('building', name, flush=True)
        try:
            row = build(ida, name, addr)
        except Exception as exc:  # noqa: BLE001
            row = {'function': name, 'address': addr, 'error': type(exc).__name__ + ': ' + str(exc)[:300]}
        rows.append(row)
    summary = {'n': len(rows), 'with_handler_parents': sum(bool(r.get('handler_parents')) for r in rows),
               'with_request_fields': sum(bool(r.get('request_fields')) for r in rows),
               'with_guard_hints': sum(bool(r.get('guard_hints')) for r in rows),
               'dynamic_queue_recommended': sum(bool(r.get('dynamic_queue_recommended')) for r in rows),
               'review_candidates': [r['function'] for r in rows if r.get('review_candidate')],
               'config_paths_nonempty': [r['function'] for r in rows if r.get('config_paths')]}
    out = {'schema': 'static-dynamic-evidence/1', 'summary': summary, 'rows': rows}
    Path(args.out).write_text(json.dumps(out, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
