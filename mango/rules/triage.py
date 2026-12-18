"""Triage view over Study chains: merge by dangerous call site, bucket for review."""
import csv
import hashlib
import re

from mango.rules.fact_rules import COMMAND_SINKS, MEMORY_SINKS

BUCKETS = {
    'A': '必看：外部/推断源 + 命令执行或无界拷贝',
    'B': '快看：弱/配置来源 + 危险调用，或外部输入 + 有界写入',
    'C': '低优先：有界/常量/重复路径',
    'D': '查漏：0 链但存在危险调用线索',
}
PRIORITY_SINKS = COMMAND_SINKS | {'strcpy', 'strcat', 'gets'}
CONSTANT = re.compile(r'\s*(0x[\da-fA-F]+|\d+)\s*')


def _constant(value):
    if value is None:
        return None
    match = CONSTANT.fullmatch(str(value))
    return int(match[1], 0) if match else None


def _unbounded(chain):
    sink = chain.get('sink', {})
    api = sink.get('api')
    if api in COMMAND_SINKS:
        return True
    write = chain.get('memory_write') or {}
    if api == 'sscanf':
        outputs = write.get('outputs', [])
        return any(item.get('unbounded_string') for item in outputs) or not outputs
    destination = write.get('destination') or {}
    if isinstance(destination, dict):
        capacity = destination.get('capacity_bytes')
    else:
        capacity = write.get('capacity')
    length = _constant(write.get('length_expression') or write.get('length'))
    if api in {'strcpy', 'strcat', 'sprintf', 'vsprintf', 'gets'}:
        return True
    if capacity is not None and length is not None:
        return length > capacity
    return True


def _site_key(chain):
    sink = chain.get('sink', {})
    address = str(sink.get('function_address') or '')
    api = str(sink.get('api') or '')
    code = ' '.join(str(sink.get('code') or '').split())
    if code:
        return address, api, code
    index = sink.get('index')
    if index is None:
        index = hashlib.sha256(code.encode('utf-8')).hexdigest()[:12]
    return address, api, index


def _bucket(chain):
    source = chain.get('source', {})
    sink = chain.get('sink', {})
    api = sink.get('api')
    dangerous = api in MEMORY_SINKS or api in COMMAND_SINKS
    kind = source.get('kind')
    if not dangerous:
        return 'C'
    write = chain.get('memory_write') or {}
    direction = write.get('direction')
    if direction == 'local_to_parameter':
        return 'C'
    if direction == 'destination_not_local_buffer':
        return 'B'
    if kind == 'external_input_candidate':
        if api in PRIORITY_SINKS and _unbounded(chain):
            return 'A'
        return 'B'
    if kind in {'controllability_unverified', 'configuration_unverified'}:
        return 'B'
    return 'C'


def bucket_for(chain):
    """Public bucket decision used by the pipeline's model-scope gate."""
    return _bucket(chain)


def _dynamic_verdicts(report):
    """Collect per-chain dynamic verdicts from report.dynamic/reviews."""
    out = {}
    dynamic = report.get('dynamic') or {}
    for item in dynamic.get('chains') or []:
        try:
            index = int(item.get('chain_index'))
        except (TypeError, ValueError):
            continue
        verdict = str(item.get('verdict') or '').strip()
        if verdict:
            out[index] = verdict
    for entry in report.get('reviews') or []:
        try:
            index = int(entry.get('chain_index'))
        except (TypeError, ValueError):
            continue
        verdict = str(((entry.get('review') or {}).get('dynamic_verdict')) or '').strip()
        if verdict:
            out.setdefault(index, verdict)
    return out


def _dynamic_summary(report):
    dynamic = report.get('dynamic')
    if not isinstance(dynamic, dict):
        return None
    keys = ('schema', 'runtime', 'counts', 'verdicts', 'positive', 'control',
            'env_broken', 'retry_on_error', 'report_json', 'report_md')
    return {key: dynamic.get(key) for key in keys if key in dynamic}


def build(report, cve_functions=None):
    cve = {str(name).casefold() for name in (cve_functions or [])}
    chains = report.get('flow', {}).get('chains', [])
    mappings = report.get('endpoints') or []
    dynamic_verdicts = _dynamic_verdicts(report)
    by_handler = {}
    for mapping in mappings:
        address = str(mapping.get('handler_address') or '').lower()
        if address:
            by_handler.setdefault(address, []).append(mapping)

    def endpoint_info(address):
        rows = by_handler.get(str(address).lower(), [])
        if rows:
            mapped = any(row.get('mapping_status') in {'found', 'candidate'} for row in rows)
            return ('mapped' if mapped else 'unmapped',
                    sorted({str(row.get('endpoint')) for row in rows if row.get('endpoint')}))
        return ('unknown' if not mappings else 'unmapped'), []

    entry_xrefs = report.get('entry_xrefs')
    auth_evidence = report.get('auth_evidence')
    auth_status = ('protected' if auth_evidence
                   else 'none' if 'auth_evidence' in report else 'unknown')

    def reachability(endpoint_status):
        if endpoint_status == 'mapped':
            return 'mapped'
        if entry_xrefs == 0:
            return 'no_xrefs'
        return 'unknown' if entry_xrefs is None else 'referenced'

    sites = {}
    for index, chain in enumerate(chains):
        key = _site_key(chain)
        sink = chain.get('sink', {})
        source = chain.get('source', {})
        endpoint_status, endpoints = endpoint_info(sink.get('function_address'))
        reach = reachability(endpoint_status)
        site = sites.setdefault(key, {
            'site_id': '', 'function': sink.get('function') or sink.get('function_address'),
            'address': str(sink.get('function_address') or ''), 'sink': sink.get('api'),
            'code': str(sink.get('code') or ''), 'bucket': _bucket(chain),
            'paths': 0, 'sources': [], 'chain_indices': [],
            'memory_write': chain.get('memory_write'),
            'endpoint_status': endpoint_status, 'endpoints': endpoints,
            'reachability': reach,
            'auth_status': auth_status, 'auth_evidence': auth_evidence,
            'cve': [], 'dynamic_verdicts': [],
        })
        site['paths'] += 1
        site['chain_indices'].append(index)
        source_item = {'api': source.get('api'), 'kind': source.get('kind')}
        if source_item not in site['sources']:
            site['sources'].append(source_item)
        if _bucket(chain) == 'A':
            site['bucket'] = 'A'
        elif _bucket(chain) == 'B' and site['bucket'] == 'C':
            site['bucket'] = 'B'
        verdict = dynamic_verdicts.get(index)
        if verdict and verdict not in site['dynamic_verdicts']:
            site['dynamic_verdicts'].append(verdict)

    def site_rank(item):
        return ({'A': 0, 'B': 1, 'C': 2}.get(item['bucket'], 3),
                {'mapped': 0, 'referenced': 1, 'unknown': 2, 'no_xrefs': 3}.get(item['reachability'], 2),
                0 if item.get('auth_status') == 'none' else 1 if item.get('auth_status') == 'protected' else 2,
                -item['paths'])

    ordered = sorted(sites.values(), key=site_rank)
    for number, site in enumerate(ordered, 1):
        site['site_id'] = f'S{number:03d}'
        name = str(site['function']).casefold()
        if name in cve:
            site['cve'] = [name]

    groups = {}
    for site in ordered:
        key = (site['address'], site['sink'])
        group = groups.setdefault(key, {
            'group_id': '', 'function': site['function'], 'address': site['address'],
            'sink': site['sink'], 'site_ids': [], 'paths': 0, 'buckets': set(),
            'sources': [], 'endpoints': set(), 'reachability': site['reachability'],
            'auth_status': site['auth_status'], 'dynamic_verdicts': [],
        })
        group['site_ids'].append(site['site_id'])
        group['paths'] += site['paths']
        group['buckets'].add(site['bucket'])
        group['endpoints'].update(site.get('endpoints') or [])
        for source in site['sources']:
            if source not in group['sources']:
                group['sources'].append(source)
        for verdict in site.get('dynamic_verdicts') or []:
            if verdict not in group['dynamic_verdicts']:
                group['dynamic_verdicts'].append(verdict)
    group_rows = sorted(groups.values(), key=lambda item: (
        min({'A': 0, 'B': 1, 'C': 2}.get(bucket, 3) for bucket in item['buckets']),
        -item['paths']))
    for number, group in enumerate(group_rows, 1):
        group['group_id'] = f'G{number:03d}'
        group['buckets'] = sorted(group['buckets'])
        group['endpoints'] = sorted(group['endpoints'])
    group_for_site = {site_id: group['group_id'] for group in group_rows for site_id in group['site_ids']}
    for site in ordered:
        site['group_id'] = group_for_site[site['site_id']]

    functions = {}
    for site in ordered:
        key = site['address']
        entry = functions.setdefault(key, {
            'function': site['function'], 'address': key, 'sites': 0, 'paths': 0,
            'buckets': {'A': 0, 'B': 0, 'C': 0}, 'site_ids': [],
            'endpoint_status': site['endpoint_status'], 'endpoints': site['endpoints'],
            'reachability': site['reachability'],
            'auth_status': site['auth_status'], 'auth_evidence': site['auth_evidence'],
            'cve': bool(site['cve']), 'dynamic_verdicts': [],
        })
        entry['sites'] += 1
        entry['paths'] += site['paths']
        entry['site_ids'].append(site['site_id'])
        entry['buckets'][site['bucket']] += 1
        for verdict in site.get('dynamic_verdicts') or []:
            if verdict not in entry['dynamic_verdicts']:
                entry['dynamic_verdicts'].append(verdict)
    function_rows = sorted(functions.values(), key=lambda item: (
        0 if item['buckets']['A'] else 1 if item['buckets']['B'] else 2,
        -item['paths']))

    counts = {letter: sum(1 for site in ordered if site['bucket'] == letter) for letter in 'ABC'}
    no_chain = []
    if not chains:
        reasons = {}
        for gap in report.get('flow', {}).get('breakpoints', []):
            reasons[gap.get('reason')] = reasons.get(gap.get('reason'), 0) + 1
        no_chain.append({
            'bucket': 'D', 'function': report.get('function') or '',
            'address': report.get('address') or '',
            'gap_reasons': sorted(reasons.items(), key=lambda item: -item[1])[:8],
        })
        counts['D'] = len(no_chain)
    else:
        counts['D'] = 0
    return {
        'schema': 'firmware-study-triage/1',
        'chains': len(chains),
        'sites': len(ordered),
        'groups': len(group_rows),
        'compression': round(len(chains) / len(ordered), 2) if ordered else 0,
        'bucket_counts': counts,
        'bucket_labels': BUCKETS,
        'sites_view': ordered,
        'groups_view': group_rows,
        'functions': function_rows,
        'no_chain': no_chain,
        'dynamic': _dynamic_summary(report),
        'meaning': '分诊只是减少人工入口；原始链与证据不变，分桶不代表漏洞结论',
    }


def write_csv(path, data):
    with open(path, 'w', encoding='utf-8-sig', newline='') as stream:
        writer = csv.writer(stream)
        writer.writerow(['group_id', 'bucket', 'site_id', 'function', 'address', 'sink', 'paths',
                         'sources', 'reachability', 'auth_status', 'endpoint_status', 'endpoints', 'cve', 'code',
                         'dynamic_verdicts'])
        for site in data.get('sites_view', []):
            sources = ';'.join(f'{item.get("api")}:{item.get("kind")}' for item in site['sources'])
            writer.writerow([site.get('group_id', ''), site['bucket'], site['site_id'],
                             site['function'], site['address'],
                             site['sink'], site['paths'], sources,
                             site.get('reachability', 'unknown'),
                             site.get('auth_status', 'unknown'),
                             site.get('endpoint_status', 'unknown'),
                             ';'.join(site.get('endpoints') or []),
                             ','.join(site.get('cve') or []), site['code'],
                             ';'.join(site.get('dynamic_verdicts') or [])])


def markdown(data, limit=20):
    counts = data['bucket_counts']
    lines = ['## 待复核清单（分诊）', '',
             f'- 原始链 {data["chains"]} 条 → 唯一危险点 {data["sites"]} 个（压缩 {data["compression"]}x）',
             f'- 按“函数 + sink API”聚合为 {data.get("groups", data["sites"])} 个复核组；组内可展开到具体语句。',
             f'- A 必看 {counts["A"]}；B 快看 {counts["B"]}；C 低优先 {counts["C"]}；D 查漏 {counts["D"]}',
             '- 原始链全部保留；分桶只决定人工顺序，不是漏洞结论。',
             '- `no_xrefs` 仅表示 IDA 未见引用，不等于死代码；需端点映射确认。',
             '- `protected` 仅表示有鉴权动作，不证明鉴权实现正确。', '']
    if data['sites_view']:
        lines += ['| 桶 | 函数 | 危险调用 | 路径数 | 可达性 | 鉴权 | 来源 |',
                  '|---|---|---|---:|---|---|---|']
        for site in data['sites_view'][:limit]:
            sources = '、'.join(f'{item.get("api")}（{item.get("kind")}）' for item in site['sources'])
            urls = site.get('endpoints') or []
            endpoint = (site.get('reachability', 'unknown')
                        + (f'（{urls[0]}）' if urls else ''))
            lines.append(f'| {site["bucket"]} | `{site["function"]}` @ {site["address"]} | '
                         f'`{site["sink"]}` | {site["paths"]} | {endpoint} | '
                         f'{site.get("auth_status", "unknown")} | {sources} |')
        if len(data['sites_view']) > limit:
            lines.append(f'| … | 其余 {len(data["sites_view"]) - limit} 个危险点见 `triage.csv` | | | | | |')
        lines.append('')
    if data['no_chain']:
        lines += ['### D 查漏（0 链）', '']
        for item in data['no_chain']:
            reasons = '、'.join(f'{reason}×{count}' for reason, count in item['gap_reasons'])
            lines.append(f'- `{item["function"]}` @ {item["address"]}：{reasons or "无可用缺口统计"}')
        lines.append('')
    return lines
