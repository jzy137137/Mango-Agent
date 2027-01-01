"""Bounded, resumable sink-reference discovery and per-caller static analysis."""
from bisect import bisect_right
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import time
import uuid

import agent

SINKS = {
    # Include the libc exec family and common imported vendor shell wrappers.
    # A target may call only its wrapper (e.g. D-Link's imported _exec_cmd) and
    # never the raw system() symbol, so omitting these hides its callers before
    # static Study can even see them.
    'cmdi': ['system', 'popen', 'doSystemCmd', 'doSystem', 'CsteSystem', 'twsystem',
             'execve', 'execv', 'execl', 'execlp', 'execle', 'execvp', 'execveat',
             '_exec_cmd', 'exec_cmd'],
    'overflow': ['strcpy', 'strcat', 'sprintf', 'vsprintf', 'gets', 'sscanf'],
}
TERMINAL = {'completed', 'budget_exhausted'}


def positive(value, name, minimum=1):
    if type(value) is not int or value < minimum:
        raise ValueError(f'{name} must be an integer >= {minimum}')
    return value


def settings(config, **overrides):
    defaults = {'max_candidates': 5, 'rounds_per_candidate': 8, 'tools_per_candidate': 24,
                'discovery_tools': 96, 'total_tools': 256}
    result = {key: overrides.get(key) if overrides.get(key) is not None
              else config.get('batch_' + key, default) for key, default in defaults.items()}
    for key, value in result.items():
        positive(value, key, 2 if key in {'rounds_per_candidate', 'tools_per_candidate'} else 1)
    return result


def counts(batch):
    queue = batch['candidates']
    outcomes = {key: sum(c.get('outcome') == key for c in queue)
                for key in ('supported', 'contradicted', 'insufficient_evidence', 'no_chain_extracted')}
    return {'discovered': len(queue),
            'processed': sum(c['status'] in TERMINAL for c in queue),
            'completed': sum(c['status'] == 'completed' for c in queue),
            'budget_exhausted': sum(c['status'] == 'budget_exhausted' for c in queue),
            'pending': sum(c['status'] == 'pending' for c in queue),
            'incomplete': sum(c['status'] not in TERMINAL | {'pending'} for c in queue),
            'total_tools': batch['discovery']['tool_calls'] + sum(c.get('tool_calls', 0) for c in queue),
            **outcomes}


def persist(folder, batch):
    batch['updated_at'] = time.time()
    batch['counts'] = counts(batch)
    agent.save_json(folder / 'batch.json', batch)
    for evidence in batch['discovery']['evidence']:
        agent.save_json(folder / 'discovery' / (evidence['id'] + '.json'), evidence)
    priority_counts = {level: sum(c.get('risk_level', 'unassessed') == level for c in batch['candidates'])
                       for level in ('high', 'medium', 'low', 'unassessed')}
    def _rank_key(candidate):
        function = candidate.get('function') or {}
        name = function.get('name')
        return (-(candidate.get('risk_score') or 0),
                name if isinstance(name, str) else '', function.get('address', ''))

    ranked_candidates = sorted(batch['candidates'], key=_rank_key)
    top_candidates = [c for c in ranked_candidates if c.get('risk_score') is not None][:3]
    report = {'status': batch['status'], 'counts': batch['counts'],
              'binary_sha256': batch['binary_sha256'], 'task': batch['task'],
              'discovery_complete': batch['discovery']['phase'] == 'complete',
              'manual_verification': 'pending', 'dynamic_validation': 'not_performed',
              'risk_priority_counts': priority_counts, 'priority_top': top_candidates,
              'priority_aggregation': '候选总分取其最高链分；优先级用于安排人工核验，不代表漏洞结论',
              'endpoint_mappings': batch.get('endpoint_mappings', []),
              'endpoint_mapping_gaps': batch.get('endpoint_mapping_gaps', []),
              'endpoint_mapping_notes': batch.get('endpoint_mapping_notes', []),
              'candidates': ranked_candidates,
              'coverage_limits': ['仅覆盖所配置的危险符号及 IDA 可解析到的引用，不保证全程序覆盖',
                                  '引用不等于调用，更不等于漏洞；每条结论均需人工核验']}
    agent.save_json(folder / 'report.json', report)
    summary = batch['counts']
    lines = ['# 固件批量静态分析（待人工核验）', '',
             '## 优先核验', '']
    if top_candidates:
        for rank, candidate in enumerate(top_candidates, 1):
            name = str(candidate['function'].get('name') or candidate['function']['address']).replace('|', '\\|').replace('\n', ' ')
            reason = '；'.join(candidate.get('risk_reasons', [])) or '详见候选报告'
            lines.append(f'{rank}. **{candidate["id"]} {name} — {candidate["risk_level"]}（{candidate["risk_score"]}/100）**；静态结论：{candidate.get("outcome", "待检查")}；{reason}')
        lines += ['', '候选总优先级取该函数最高风险链的分数；高分只表示先核查，不等于漏洞确认。', '']
    else:
        lines += ['尚无候选生成风险分数；运行或刷新候选分析后会显示排序。', '']
    lines += [
             f'- 运行状态：{batch["status"]}', f'- 目标：{batch["binary"]}',
             f'- 分析方向：{batch["focus"]}', f'- 任务：{batch["task"]}',
             f'- 候选收集完成：{report["discovery_complete"]}',
             f'- 候选 {summary["discovered"]} 项，已处理 {summary["processed"]} 项，待处理 {summary["pending"]} 项，未完成/错误 {summary["incomplete"]} 项。',
             f'- 已完成处理 {summary["completed"]} 项，预算耗尽 {summary["budget_exhausted"]} 项。',
             f'- 静态结论：支持风险 {summary["supported"]}，存在反证 {summary["contradicted"]}，证据不足 {summary["insufficient_evidence"]}。',
             f'- 未提取出可分析数据流链：{summary["no_chain_extracted"]} 项（不代表安全或漏洞）。',
             f'- 调查优先级：高 {priority_counts["high"]}，中 {priority_counts["medium"]}，低 {priority_counts["low"]}，未评估 {priority_counts["unassessed"]}（优先级不等于漏洞结论）。',
             f'- 工具查询总数：{summary["total_tools"]} / {batch["limits"]["total_tools"]}',
             '- 候选按调用者函数去重，同一函数内的多个危险符号引用合并保留。',
             '- 人工核验：待完成；动态验证：未执行。', '',
             '## 候选清单（按调查优先级排序）', '', '| 排名 | 编号 | 函数 | 优先级 | 危险符号引用 | 执行状态 | 静态结论 | 详细报告 |',
             '|---:|---|---|---|---|---|---|---|']
    for rank, candidate in enumerate(ranked_candidates, 1):
        symbols = ', '.join(dict.fromkeys(r['sink'] for r in candidate['references']))
        name = str(candidate['function'].get('name') or candidate['function']['address']).replace('|', '\\|').replace('\n', ' ')
        endpoint_names = ', '.join(m.get('endpoint', '') for m in candidate.get('endpoint_mappings', []))
        if endpoint_names:
            name += '；接口：' + endpoint_names
        link = f'[查看](candidates/{candidate["id"]}/report.md)' if candidate.get('run_created') else '未分析'
        risk = candidate.get('risk_level', 'unassessed')
        score = candidate.get('risk_score')
        priority = f'{risk} ({score}/100)' if score is not None else risk
        lines.append(f'| {rank} | {candidate["id"]} | {name} @ {candidate["function"]["address"]} | {priority} | {symbols} | '
                     f'{candidate["status"]} | {candidate.get("outcome", "待检查")} | {link} |')
    endpoint_mappings = batch.get('endpoint_mappings', [])
    lines += ['', '## 网页接口线索', '',
              '“已映射”表示有登记证据能指向处理函数；“待确认”表示只找到字符串引用或比较线索，尚未证明实际处理函数。']
    if endpoint_mappings:
        lines += ['', '| 接口 | 处理函数 | 状态 | 发现方式 |', '|---|---|---|---|']
        for item in endpoint_mappings:
            handler = item.get('handler') or item.get('handler_address') or '尚未定位'
            lines.append(f'| {item.get("endpoint", "")} | {handler} | {item.get("mapping_status", "candidate")} | {item.get("method", "")} |')
    else:
        lines.append('本次没有提取到网页接口线索；可能是该 ELF 不提供网页服务，或接口由未覆盖的分发表实现。')
    if batch.get('endpoint_mapping_gaps'):
        lines += ['', '映射过程中的缺口：'] + ['- ' + str(x) for x in batch['endpoint_mapping_gaps'][:30]]
    if batch.get('endpoint_mapping_notes'):
        lines += ['', '补充说明：'] + ['- ' + str(x) for x in batch['endpoint_mapping_notes'][:10]]
    lines += ['', '## 覆盖边界', ''] + ['- ' + x for x in report['coverage_limits']]
    if batch['discovery'].get('notes'):
        lines += ['', '## 收集说明', ''] + ['- ' + x for x in batch['discovery']['notes']]
    (folder / 'report.md').write_text('\n'.join(lines) + '\n', encoding='utf-8')


def prepare(binary, focus, task, config, ida, limits, sinks=None, run_root=None):
    if focus not in {'cmdi', 'overflow', 'general'}:
        raise ValueError('Unknown analysis focus')
    if not isinstance(task, str) or len(task) > 4000:
        raise ValueError('Task must be a string of at most 4000 characters')
    names = sinks if sinks is not None else (SINKS['cmdi'] + SINKS['overflow'] if focus == 'general' else SINKS[focus])
    if not names or any(not isinstance(n, str) or not 1 <= len(n) <= 200 for n in names):
        raise ValueError('Sink names must contain 1..200 characters')
    for key in ('max_candidates', 'rounds_per_candidate', 'tools_per_candidate', 'discovery_tools', 'total_tools'):
        positive(limits[key], key, 2 if key in {'rounds_per_candidate', 'tools_per_candidate'} else 1)
    binary = Path(binary).resolve(strict=True)
    with binary.open('rb') as stream:
        if stream.read(4) != b'\x7fELF':
            raise ValueError('Batch analysis requires an ELF file')
    sha = hashlib.sha256(binary.read_bytes()).hexdigest()
    metadata = ida.metadata()
    agent.check_identity({'sha256': sha}, metadata)
    folder = (Path(run_root) if run_root else agent.ROOT / 'runs') / (
        'batch-' + time.strftime('%Y%m%d-%H%M%S') + '-' + uuid.uuid4().hex[:6])
    folder.mkdir(parents=True)
    batch = {'schema': 'firmware-batch/1', 'status': 'collecting', 'binary': str(binary),
             'binary_sha256': sha, 'ida_metadata': metadata, 'focus': focus,
             'task': task or '批量检查危险符号引用，逐项追踪输入、传播、校验与可达性，保留证据缺口',
             'sinks': list(dict.fromkeys(names)), 'limits': dict(limits), 'candidates': [],
             'discovery': {'phase': 'functions', 'offset': 0, 'functions': [], 'tasks': [], 'index': 0,
                           'filtered_references': [],
                           'tool_calls': 0, 'seen': [], 'evidence': [], 'notes': []}}
    persist(folder, batch)
    return folder, batch


def refresh(folder, batch):
    """A child checkpoint is authoritative if interrupted before the parent checkpoint."""
    for candidate in batch['candidates']:
        path = folder / 'candidates' / candidate['id'] / 'state.json'
        if path.is_file():
            state = agent.read_json(path)
            candidate.update(status=state['status'], tool_calls=state['tool_calls'],
                             rounds=state['round'], run_created=True)
            if state.get('review'):
                candidate['outcome'] = state['review']['status']
                candidate['summary'] = state['review']['summary']
        report_path = folder / 'candidates' / candidate['id'] / 'report.json'
        if report_path.is_file():
            try:
                from mango.rules.fact_rules import risk_assessment
                report = agent.read_json(report_path)
                address = candidate.get('function', {}).get('address')
                mappings = [m for m in batch.get('endpoint_mappings', [])
                            if _same_address(m.get('handler_address'), address)]
                if mappings:
                    report['endpoints'] = mappings
                    agent.save_json(report_path, report)
                    candidate['endpoint_mappings'] = mappings
                flow = report.get('flow', {}).get('chains', [])
                ranked = []
                for item in report.get('reviews', []):
                    index = item.get('chain_index')
                    if not isinstance(index, int) or not 0 <= index < len(flow):
                        continue
                    review = item.get('review', {})
                    risk = risk_assessment(flow[index], review.get('facts'), mappings)
                    ranked.append(risk)
                if ranked:
                    best = max(ranked, key=lambda r: r.get('score', 0))
                    candidate.update(risk_level=best['level'], risk_score=best['score'],
                                     risk_reasons=best.get('reasons', []))
            except (OSError, ValueError, KeyError, TypeError):
                candidate.setdefault('risk_level', 'unassessed')


def _same_address(left, right):
    try:
        return int(str(left), 0) == int(str(right), 0)
    except (TypeError, ValueError):
        return False


def discover_endpoint_mappings(folder, batch, ida):
    """Use registration, string-xref, and strcmp-chain evidence for route mapping."""
    if (batch.get('endpoint_mapping_status') == 'complete'
            and batch.get('endpoint_mapping_version') == 2):
        return
    from mango.analysis import endpoint_analysis
    functions = batch['discovery']['functions']
    by_name = {f['name']: f for f in functions if isinstance(f.get('name'), str)}
    mappings, gaps, notes = [], [], []
    for symbol in endpoint_analysis.REGISTRATIONS:
        target = by_name.get(symbol)
        if not target:
            try:
                ev = discovery_query(folder, batch, ida, 'function_by_name', {'name': symbol})
                if ev.get('ok'):
                    target = ev['result']
            except Exception as exc:
                gaps.append(f'{symbol}: {exc}')
        if not target:
            notes.append(f'{symbol} 未出现在当前 ELF 中；继续使用字符串引用与比较链方法查找。')
            continue
        try:
            refs = discovery_query(folder, batch, ida, 'xrefs', {'address': target['address']})
        except Exception as exc:
            gaps.append(f'{symbol} xrefs: {exc}')
            continue
        caller_rows = refs.get('result') if isinstance(refs.get('result'), list) else []
        callers = {}
        for ref in caller_rows:
            function_info = ref.get('function') if isinstance(ref, dict) else None
            if not isinstance(function_info, dict) or not function_info.get('address'):
                # String/data xrefs can legitimately have no containing function.
                continue
            callers[function_info['address']] = function_info.get('name')
        for address, name in callers.items():
            try:
                ev = discovery_query(folder, batch, ida, 'decompile', {'address': address})
                if not ev.get('ok') or not isinstance(ev.get('result'), str):
                    continue
                fn = {'address': address, 'name': name or address, 'code': ev['result'], 'evidence_id': ev['id']}
                def resolve(handler):
                    found = by_name.get(handler)
                    return found or None
                mappings.extend(endpoint_analysis.extract(fn, resolve))
            except Exception as exc:
                gaps.append(f'{name or address}: {exc}')

    # fwmap-style route inventory: enumerate IDA strings first, then follow references.
    # A string reference alone is never promoted to a handler mapping.
    route_strings = {}
    offset = 0
    remaining = max(0, batch['limits']['discovery_tools'] - batch['discovery']['tool_calls'])
    page_limit = min(30, remaining)
    if page_limit == 0:
        gaps.append('接口映射没有剩余查询预算；可提高 discovery_tools 后重试。')
    for _ in range(page_limit):  # at most 3,000 strings per pass; keep discovery bounded
        try:
            page = discovery_query(folder, batch, ida, 'string_page', {'offset': offset, 'count': 100})
        except Exception as exc:
            gaps.append(f'endpoint string inventory stopped at offset {offset}: {exc}')
            break
        result = page.get('result')
        rows = result.get('data', []) if isinstance(result, dict) else []
        for item in rows:
            if not isinstance(item, dict):
                continue
            value = item.get('string') or item.get('value') or item.get('text')
            address = item.get('address')
            if value and address and endpoint_analysis.looks_like_dynamic_endpoint(value):
                route_strings.setdefault(str(value), str(address))
        next_offset = result.get('next_offset') if isinstance(result, dict) else None
        if not rows or next_offset is None or next_offset == offset:
            break
        offset = next_offset
    else:
        reason = ('查询预算用完' if batch['discovery']['tool_calls'] >= batch['limits']['discovery_tools']
                  else '单轮 3,000 条字符串扫描上限')
        gaps.append(f'接口字符串扫描达到{reason}；可能还有未扫描页面。')

    decompiled = {}
    for route, string_address in list(route_strings.items())[:20]:
        if batch['discovery']['tool_calls'] >= batch['limits']['discovery_tools']:
            gaps.append('接口引用追踪达到 discovery_tools 查询预算上限。')
            break
        try:
            refs = discovery_query(folder, batch, ida, 'xrefs', {'address': string_address})
        except Exception as exc:
            gaps.append(f'{route}: string xrefs unavailable: {exc}')
            continue
        for ref in refs.get('result', []) if isinstance(refs.get('result'), list) else []:
            function_info = ref.get('function') if isinstance(ref, dict) else None
            if not isinstance(function_info, dict) or not function_info.get('address'):
                continue
            address = function_info['address']
            if address not in decompiled:
                if batch['discovery']['tool_calls'] >= batch['limits']['discovery_tools']:
                    gaps.append('接口伪代码查询达到 discovery_tools 查询预算上限。')
                    break
                try:
                    decompiled[address] = discovery_query(folder, batch, ida, 'decompile', {'address': address})
                except Exception as exc:
                    gaps.append(f'{route} @ {address}: decompile unavailable: {exc}')
                    continue
            body = decompiled[address]
            code = body.get('result') if body.get('ok') else None
            if not isinstance(code, str):
                continue
            fn = {'address': address, 'name': function_info.get('name', address),
                  'code': code, 'evidence_id': body['id']}
            hint = endpoint_analysis.compare_chain_hint(route, fn, refs.get('id'), ref)
            if hint:
                mappings.append(hint)
            else:
                # Keep the string reference without mislabeling its containing
                # function as the route handler.
                mappings.append({'endpoint': route, 'handler': None, 'handler_address': None,
                    'method': 'string-xref', 'mapping_status': 'candidate',
                    'access_conditions_status': 'unverified',
                    'evidence': {'evidence_id': refs.get('id'), 'reference': ref,
                                 'function_address': address,
                                 'function_name': function_info.get('name')},
                    'gaps': ['字符串被该函数引用，但引用本身不能证明它是处理函数']})

    # Deduplicate identical evidence produced by repeated string references.
    unique = {}
    for item in mappings:
        key = (item.get('endpoint'), item.get('handler_address'), item.get('method'),
               item.get('evidence_id') or item.get('evidence', {}).get('evidence_id'),
               item.get('reference', {}).get('address') if isinstance(item.get('reference'), dict) else None)
        unique.setdefault(key, item)
    mappings = list(unique.values())
    batch['endpoint_mappings'] = mappings
    batch['endpoint_mapping_gaps'] = gaps
    batch['endpoint_mapping_notes'] = notes
    batch['endpoint_mapping_status'] = 'partial' if gaps else 'complete'
    batch['endpoint_mapping_version'] = 2
    for candidate in batch['candidates']:
        matched = [m for m in mappings if _same_address(
            m.get('handler_address'), candidate.get('function', {}).get('address'))]
        if matched:
            candidate['endpoint_mappings'] = matched
    persist(folder, batch)


def check_target(batch, ida):
    binary = Path(batch['binary'])
    sha = hashlib.sha256(binary.read_bytes()).hexdigest()
    if sha != batch['binary_sha256']:
        raise ValueError('Batch target file changed since discovery')
    agent.check_identity({'sha256': sha}, ida.metadata())
    ida.expected_sha256 = sha
    ida.mango = None


def discovery_query(folder, batch, ida, tool, args):
    discovery = batch['discovery']
    prior = next((e for e in reversed(discovery['evidence']) if e['tool'] == tool and e['args'] == args), None)
    if prior and prior.get('ok'):
        return prior
    signature = json.dumps([tool, args], sort_keys=True)
    if signature in discovery['seen']:
        discovery['seen'].remove(signature)  # a failed attempt can be retried, still consuming the original budget
    cap = min(batch['limits']['discovery_tools'],
              batch['limits']['total_tools'] - sum(c.get('tool_calls', 0) for c in batch['candidates']))
    result = agent.record(discovery, tool, args, '批量候选收集；符号引用不是已确认漏洞', ida,
                          {'max_tool_calls': cap})
    if result.get('error') in {'tool_budget_exhausted', 'duplicate_request'}:
        raise RuntimeError('Candidate discovery stopped: ' + result['error'])
    if result.get('ok'):
        return result
    # Missing symbol is a coverage limitation. Transport/database errors must stop collection.
    error = result.get('error', '')
    if tool != 'function_by_name' or not any(x in error.lower() for x in ('not found', 'no function', 'does not exist')):
        persist(folder, batch)
        raise RuntimeError(error)
    return result


def add_references(batch, task, evidence):
    functions = batch['discovery']['functions']
    ranges = sorted((int(f['address'], 16), int(f['size'], 0), f) for f in functions)
    starts = [r[0] for r in ranges]
    by_address = {c['function']['address']: c for c in batch['candidates']}
    refs = evidence['result']
    if not isinstance(refs, list):
        raise ValueError('Invalid IDA xrefs result')
    for ref in refs:
        agent.validate_address(ref.get('address'))
        address = int(ref['address'], 16)
        index = bisect_right(starts, address) - 1
        if index < 0 or address >= ranges[index][0] + ranges[index][1]:
            continue  # GOT/data references without an observed containing function are not executable candidates.
        function = ranges[index][2]
        raw_name = function.get('name')
        function_name = raw_name.lstrip('.') if isinstance(raw_name, str) else ''
        name_text = raw_name if isinstance(raw_name, str) else ''
        is_short = ranges[index][1] <= 0x40
        is_named_thunk = (name_text.startswith('.') or function_name == task['name']
                          or name_text.startswith('__imp_')
                          or name_text.lower().startswith(('plt_', 'j_')))
        same_as_sink = _same_address(function['address'], task.get('address'))
        if is_short and (is_named_thunk or same_as_sink):
            # An xref to a second import/PLT entry can land inside the first named thunk.
            # Preserve it as evidence, not as an independent business-logic candidate.
            batch['discovery'].setdefault('filtered_references', []).append({
                'function': function, 'reference': ref, 'sink': task['name'],
                'discovery_evidence': evidence['id'], 'reason': 'short sink-named/import/PLT thunk; not a business caller'})
            continue
        # Some old IDA plugins return the query address in ref.function.address, not the function start.
        # Resolve using observed list_functions ranges instead of trusting that field.
        candidate = by_address.get(function['address'])
        if candidate is None:
            candidate = {'id': f'C{len(batch["candidates"]) + 1:04d}', 'function': function,
                         'references': [], 'status': 'pending', 'tool_calls': 0, 'rounds': 0}
            batch['candidates'].append(candidate)
            by_address[function['address']] = candidate
        item = {'sink': task['name'], 'sink_address': task['address'], 'address': ref['address'],
                'type': ref.get('type', 'unknown'), 'discovery_evidence': evidence['id']}
        if item not in candidate['references']:
            candidate['references'].append(item)


def collect(folder, batch, ida):
    discovery = batch['discovery']
    while discovery['phase'] == 'functions':
        evidence = discovery_query(folder, batch, ida, 'functions', {'offset': discovery['offset'], 'count': 100})
        result = evidence['result']
        if not isinstance(result, dict) or not isinstance(result.get('data'), list):
            raise ValueError('Invalid IDA function page')
        for function in result['data']:
            agent.validate_address(function.get('address'))
            # IDA can expose unnamed functions (name=null), especially on stripped
            # MIPS binaries. They are still valid range candidates; only reject a
            # non-string name or a non-positive size.
            if (function.get('name') is not None and
                    not isinstance(function.get('name'), str)) or int(function['size'], 0) <= 0:
                raise ValueError('Invalid function range')
        discovery['functions'].extend(result['data'])
        following = result.get('next_offset')
        if following is None:
            discovery['phase'] = 'references'
            for name in batch['sinks']:
                matches = [f for f in discovery['functions']
                           if isinstance(f.get('name'), str) and
                           (f['name'].lstrip('.') == name or f['name'] == '__imp_' + name)]
                unique = {f['address']: f for f in matches}
                discovery['tasks'].extend([{'name': name, 'address': f['address']} for f in unique.values()]
                                         or [{'name': name, 'address': None}])
        elif type(following) is not int or following <= discovery['offset']:
            raise ValueError('IDA pagination did not advance')
        else:
            discovery['offset'] = following
        persist(folder, batch)
    while discovery['phase'] == 'references' and discovery['index'] < len(discovery['tasks']):
        task = discovery['tasks'][discovery['index']]
        if task['address'] is None:
            evidence = discovery_query(folder, batch, ida, 'function_by_name', {'name': task['name']})
            if not evidence.get('ok'):
                discovery['notes'].append(f'{task["name"]} 未解析，不能据此断言不存在相关行为。')
                discovery['index'] += 1
                persist(folder, batch)
                continue
            task['address'] = evidence['result']['address']
            agent.validate_address(task['address'])
            persist(folder, batch)
        evidence = discovery_query(folder, batch, ida, 'xrefs', {'address': task['address']})
        add_references(batch, task, evidence)
        discovery['index'] += 1
        persist(folder, batch)
    if discovery['phase'] == 'references':
        discovery['phase'] = 'complete'
        if discovery.get('filtered_references'):
            discovery['notes'].append(f'另有 {len(discovery["filtered_references"])} 个短点前缀函数引用疑似导入跳板，'
                                      '未进入业务候选；详情保存在 discovery.filtered_references。这是启发式过滤，不是安全结论。')
        # Sink-xref discovery alone misses entry handlers that only reach a sink
        # through a helper or a dispatch table (for example a *_main function).
        # Seed these named entry functions as candidates too; this is unbiased
        # function-list-based discovery, not a firmware-specific allow-list.
        known_addresses = {c['function']['address'] for c in batch['candidates']}
        seeded = []
        for function in discovery['functions']:
            if not isinstance(function.get('name'), str):
                continue
            name = function['name'].lstrip('.')
            if (not name.endswith('_main') or name in {'main', '__uClibc_main'}
                    or name.startswith('__')):
                continue
            if function['address'] in known_addresses:
                continue
            candidate = {'id': f'C{len(batch["candidates"]) + 1:04d}',
                         'function': function, 'references': [],
                         'status': 'pending', 'tool_calls': 0, 'rounds': 0}
            batch['candidates'].append(candidate)
            known_addresses.add(function['address'])
            seeded.append({'id': candidate['id'], 'name': name,
                           'address': function['address']})
        if seeded:
            discovery['named_main_candidates'] = seeded
            discovery['notes'].append(
                f'另按命名入口（*_main）补充 {len(seeded)} 个候选；'
                '这些函数没有直接危险符号引用，但可能是间接到达 sink 的 handler。')
        # Round-robin across sink groups gives different sink families a turn, without a vulnerability score.
        pending = list(batch['candidates'])
        ordered = []
        while pending:
            progressed = False
            for sink in batch['sinks']:
                candidate = next((c for c in pending if any(r['sink'] == sink for r in c['references'])), None)
                if candidate is not None:
                    ordered.append(candidate)
                    pending.remove(candidate)
                    progressed = True
            if not progressed:
                # Named-entry candidates have no direct sink reference.  Keep
                # them after the sink-ordered queue instead of spinning.
                ordered.extend(pending)
                pending = []
        batch['candidates'] = ordered
        batch['status'] = 'ready' if ordered else 'no_candidates'
        persist(folder, batch)


def child_config(config, batch, remaining):
    return dict(config, max_rounds=batch['limits']['rounds_per_candidate'],
                max_tool_calls=min(batch['limits']['tools_per_candidate'], remaining))


def _run_dynamic(batch, candidate, config, child_dir):
    """批量里每个候选静态跑完后，可选地接一次动态验证。"""
    cfg = batch.get('dynamic') or {}
    if not cfg.get('enabled'):
        return None
    from mango.dynamic.dynamic_runner import run_for_folder
    try:
        result = run_for_folder(child_dir, config, binary=batch['binary'],
                                rootfs=cfg.get('rootfs'), port=cfg.get('port', 80),
                                host=cfg.get('host', '127.0.0.1'),
                                bootstrap_path=cfg.get('bootstrap'),
                                retry_on_error=cfg.get('retry_on_error', True))
        summary = {'verdicts': result['verdicts'], 'counts': result['counts'],
                   'positive': result['positive'],
                   'env_broken': result.get('env_broken', False)}
        positive = [f'{name}={count}' for name, count in summary['verdicts'].items() if count]
        print(f'Dynamic {candidate["id"]}: ' + (', '.join(positive) or '无正向证据'))
    except Exception as exc:                            # noqa: BLE001
        summary = {'error': str(exc)}
        print(f'Dynamic {candidate["id"]} skipped: {exc}')
    batch.setdefault('dynamic_results', {})[candidate['id']] = summary
    return summary


def analyze(folder, batch, ida, config, max_candidates=None):
    quota = batch['limits']['max_candidates'] if max_candidates is None else positive(max_candidates, 'max_candidates')
    refresh(folder, batch)
    for candidate in batch['candidates']:
        if candidate['status'] in TERMINAL:
            continue
        if quota == 0:
            break
        remaining = batch['limits']['total_tools'] - counts(batch)['total_tools']
        child_dir = folder / 'candidates' / candidate['id']
        path = child_dir / 'state.json'
        if remaining <= 0 and not path.is_file():
            batch['status'] = 'total_budget_exhausted'
            persist(folder, batch)
            return
        check_target(batch, ida)
        if batch.get('analysis_method') == 'study':
            from mango.tools.study_pipeline import Pipeline
            per_tools = min(batch['limits']['tools_per_candidate'], remaining)
            if path.is_file():
                saved = agent.read_json(path)
                per_tools = saved['limits']['max_tool_calls']
            pipeline = Pipeline(batch['binary'], candidate['function']['address'], config, ida,
                                child_dir, per_tools, 2, batch['limits']['rounds_per_candidate'])
            print(f'Study {candidate["id"]}: {candidate["function"]["name"]}', flush=True)
            try:
                pipeline.run(use_model=True)
            finally:
                refresh(folder, batch)
                persist(folder, batch)
            _run_dynamic(batch, candidate, config, child_dir)
            persist(folder, batch)
            quota -= 1
            continue
        if path.is_file():
            state = agent.read_json(path)
            current_config = dict(config, **state['limits'])
            current_config['max_tool_calls'] = min(current_config['max_tool_calls'], state['tool_calls'] + max(0, remaining))
        else:
            child_dir.mkdir(parents=True, exist_ok=True)
            current_config = child_config(config, batch, remaining)
            state = {'schema': agent.SCHEMA, 'analysis_kind': 'autonomous', 'status': 'pending_model',
                     'mode': 'api', 'bound_binary': batch['binary'], 'binary_sha256': batch['binary_sha256'],
                     'ida_metadata': batch['ida_metadata'], 'allow_mango': False,
                     'candidate': {'id': candidate['id'], 'function': candidate['function'],
                                   'references': candidate['references']},
                     'batch_candidate': True,
                     'task': {'focus': batch['focus'], 'goal': batch['task']},
                     'limits': {'max_rounds': current_config['max_rounds'],
                                'max_tool_calls': current_config['max_tool_calls']},
                     'round': 0, 'tool_calls': 0, 'seen': [], 'evidence': []}
            agent.persist(child_dir, state, current_config)
            agent.record(state, 'decompile', {'address': candidate['function']['address']},
                         '读取本候选调用者的代码，检查已观察到的危险符号引用', ida, current_config)
            agent.persist(child_dir, state, current_config)
        candidate.update(status='running', run_created=True, tool_calls=state['tool_calls'])
        batch['status'] = 'running'
        persist(folder, batch)
        print(f'Analyzing {candidate["id"]}: {candidate["function"]["name"]} @ {candidate["function"]["address"]}', flush=True)
        state['status'] = 'pending_model'
        state.pop('error', None)
        agent.bind_tools(ida, state, current_config, child_dir)
        ida.evidence_checkpoint = lambda current, dest=child_dir, cfg=current_config: agent.persist(dest, current, cfg)
        try:
            agent.run_api(child_dir, state, ida, current_config)
        finally:
            ida.evidence_checkpoint = None
            refresh(folder, batch)
            persist(folder, batch)
        quota -= 1
    batch['status'] = ('completed' if all(c['status'] in TERMINAL for c in batch['candidates'])
                       else 'pending_candidates') if batch['candidates'] else 'no_candidates'
    persist(folder, batch)


def _run(folder, batch, ida, config, collect_only=False, max_candidates=None):
    folder = Path(folder)
    try:
        check_target(batch, ida)
        batch.pop('error', None)
        refresh(folder, batch)
        collect(folder, batch, ida)
        if not collect_only and batch['candidates']:
            agent.model_settings(config)
            discover_endpoint_mappings(folder, batch, ida)
            analyze(folder, batch, ida, config, max_candidates)
    except KeyboardInterrupt:
        refresh(folder, batch)
        batch['status'] = 'interrupted'
        persist(folder, batch)
        raise
    except Exception as exc:
        refresh(folder, batch)
        batch.update(status='error', error=str(exc))
        persist(folder, batch)
        raise
    persist(folder, batch)


@contextmanager
def run_lock(folder):
    """OS-held lock is released on process exit, so a crash leaves no stale owner."""
    with (Path(folder) / '.batch.lock').open('a+b') as stream:
        if stream.tell() == 0:
            stream.write(b'0')
            stream.flush()
        stream.seek(0)
        try:
            if os.name == 'nt':
                import msvcrt
                msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise RuntimeError('This batch is already running in another process') from None
        try:
            yield
        finally:
            stream.seek(0)
            if os.name == 'nt':
                msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(stream.fileno(), fcntl.LOCK_UN)


def run(folder, batch, ida, config, collect_only=False, max_candidates=None, total_tools=None):
    folder = Path(folder)
    with run_lock(folder):
        # Refresh only after taking the lock: another invocation may just have finished.
        latest = agent.read_json(folder / 'batch.json')
        batch.clear()
        batch.update(latest)
        if total_tools is not None:
            extend_budget(folder, batch, total_tools)
        _run(folder, batch, ida, config, collect_only, max_candidates)


def extend_budget(folder, batch, total_tools):
    positive(total_tools, 'total_tools')
    old = batch['limits']['total_tools']
    if total_tools < max(old, counts(batch)['total_tools']):
        raise ValueError('Resume total tool budget cannot be reduced below its saved ceiling/usage')
    if total_tools != old:
        batch.setdefault('budget_changes', []).append({'time': time.time(), 'old': old, 'new': total_tools})
        batch['limits']['total_tools'] = total_tools
        persist(Path(folder), batch)
