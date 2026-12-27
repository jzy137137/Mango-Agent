"""Models supply cited facts, never verdicts. Rules assign static evidence levels."""
import re

from mango.analysis.flow_analysis import gap_severity, masked, statements

FIELDS = ('input_controlled', 'propagation', 'guard_effective', 'shell_execution', 'reachable')
MEMORY_SINKS = {'strcpy', 'cmsUtl_strcpy', 'strncpy', 'strcat', 'strncat',
                'sprintf', 'vsprintf', 'memcpy', 'sscanf', 'gets'}
COMMAND_SINKS = {'system', '_system', 'popen', 'FCGI_popen', 'doSystemCmd', 'doSystem',
                 'CsteSystem', 'twsystem', 'rut_doSystemAction'}
GUARD_EVIDENCE = re.compile(r'\b(?:if|switch|while|for)\b|[<>]|[!=]=|\b[A-Za-z_]\w*\s*\(')
REVIEW_EXECUTION_STATES = ('completed', 'budget_exhausted', 'failed', 'not_analyzed', 'unrecorded')
FACT_GAP_COVERAGE = {
    # A cited yes-fact replaces the extraction-level "not verified" note for
    # exactly the dimension it covers. Unknown facts leave the gap in force.
    'reachable': {'control_flow_not_proven'},
    'write_exceeds_capacity': {'formatted_output_bounds_unverified'},
}


def fields_for(chain):
    if chain['sink']['api'] in MEMORY_SINKS:
        return ('input_controlled', 'propagation', 'guard_effective',
                'write_exceeds_capacity', 'reachable')
    return FIELDS


def summarize_reviews(reviews, chain_count):
    counts = dict.fromkeys(REVIEW_EXECUTION_STATES, 0)
    counts.update(total=chain_count, pending=max(0, chain_count - len(reviews)), judged_insufficient=0)
    for entry in reviews:
        review = entry['review']
        status = review.get('execution_status')
        counts[status if status in REVIEW_EXECUTION_STATES else 'unrecorded'] += 1
        if status == 'completed' and review.get('status') == 'insufficient_evidence':
            counts['judged_insufficient'] += 1
    return counts


def relevant_gaps(chain, gaps):
    """Keep unknown scope; ignore later branches for a straight-line local chain."""
    sink = chain.get('sink', {})
    locations = [chain.get('source', {}).get('location', {}), sink]
    locations += chain.get('propagation', [])
    addresses = {str(x['function_address']).lower() for x in locations if x.get('function_address')}
    steps = {(x.get('evidence_id'), x.get('index')) for x in locations if x.get('index') is not None}
    sink_index, evidence_id = sink.get('index'), sink.get('evidence_id')
    local_prefix = (sink.get('straight_line_prefix') and evidence_id and type(sink_index) is int
                    and all(loc.get('evidence_id') == evidence_id and type(loc.get('index')) is int
                            and loc['index'] <= sink_index for loc in locations))
    structural = {'control_flow_not_proven', 'expression_context_unresolved', 'parameter_arity_mismatch',
                  'function_budget', 'statement_budget', 'trace_limit', 'chain_budget',
                  'caller_context_unavailable', 'caller_function_unresolved',
                  'caller_context_limit', 'caller_context_analysis_failed'}
    relevant = []
    for gap in gaps:
        location = gap.get('location', {})
        address, index = location.get('function_address'), location.get('index')
        if addresses and address and str(address).lower() not in addresses:
            continue
        if (local_prefix and gap['reason'] in {'control_flow_not_proven', 'expression_context_unresolved'}
                and location.get('evidence_id') == evidence_id and type(index) is int and index > sink_index):
            continue
        if gap['reason'] in structural or index is None or (location.get('evidence_id'), index) in steps:
            relevant.append(gap)
    return relevant


def risk_assessment(chain, facts=None, mappings=()):
    """Rank investigation priority by combining independent evidence signals.

    This is a triage score, not a vulnerability verdict. Missing or uncertain
    facts never become proof merely because the score is high.
    """
    score = 0
    reasons = []
    source = chain.get('source', {})
    if source.get('kind') == 'external_input_candidate':
        score += 25
        reasons.append('外部输入候选')
    elif source.get('kind') == 'configuration_unverified':
        score += 8
        reasons.append('配置来源尚未核实')
    elif source.get('kind') == 'controllability_unverified':
        score += 8
        reasons.append('输入来源可能相关，但是否受外部控制尚未核实')

    values = {name: fact.get('value') for name, fact in (facts or {}).items()
              if isinstance(fact, dict)}
    if values.get('propagation') == 'yes' or (values.get('propagation') != 'no' and chain.get('propagation')):
        score += 20
        reasons.append('存在源到危险操作的传播链')

    api = chain.get('sink', {}).get('api')
    write = chain.get('memory_write') or {}
    if api in MEMORY_SINKS:
        score += 10
        reasons.append(f'涉及内存写入操作 {api}')
    outputs = write.get('outputs', []) if api == 'sscanf' else []
    unbounded = [item for item in outputs if item.get('unbounded_string')]
    if unbounded:
        score += 20
        reasons.append(f'{len(unbounded)} 个 sscanf 字符串字段没有宽度限制')
        copy_bounds = []
        for step in chain.get('propagation', []):
            code = step.get('code', '') if isinstance(step, dict) else str(step)
            match = re.search(r'\b(?:strncpy|memcpy)\s*\([^,]+,[^,]+,\s*(0x[\da-fA-F]+|\d+)', code)
            if match:
                token = match[1]
                copy_bounds.append(int(token, 16 if token.lower().startswith('0x') else 10))
        bound = max(copy_bounds, default=None)
        combined = []
        for index, item in enumerate(outputs):
            capacity = item.get('destination', {}).get('capacity_bytes')
            if (item.get('unbounded_string') and isinstance(capacity, int) and bound is not None
                    and bound > capacity + 2 * index - 1):
                combined.append((index, capacity))
        if combined:
            score += 20
            index, capacity = combined[0]
            reasons.append(f'证据可组合：传播链存在最多 {bound} 字节的定长复制，而 sscanf 第 {index + 1} 个输出位置剩余 {capacity} 字节；存在超过空间的可能，仍需核对实际输入与路径')
        else:
            small = [item for item in unbounded
                     if isinstance(item.get('destination', {}).get('capacity_bytes'), int)
                     and item['destination']['capacity_bytes'] <= 128]
            if small:
                score += 15
                reasons.append('至少一个无宽度限制字段的目标位置剩余空间不超过 128 字节')

    if values.get('input_controlled') == 'yes' and source.get('kind') == 'external_input_candidate':
        score += 10
        reasons.append('模型判定外部输入可控')
    elif values.get('input_controlled') == 'yes' and source.get('kind') == 'configuration_unverified':
        reasons.append('模型称输入可控，但来源标记为配置且尚未核实；未计入外部输入加分')
    if values.get('guard_effective') == 'yes':
        score -= 25
        reasons.append('发现有效保护线索，优先级下调')
    elif values.get('guard_effective') == 'no':
        score += 5
        reasons.append('模型未发现有效保护')

    mapped = any(m.get('mapping_status') == 'found' for m in mappings)
    if mapped:
        score += 10
        reasons.append('找到入口到处理函数的注册映射；访问控制仍需单独核验')

    score = max(0, min(100, score))
    level = 'high' if score >= 70 else 'medium' if score >= 40 else 'low'
    return {'level': level, 'score': score, 'reasons': reasons,
            'meaning': '调查优先级，不代表漏洞已确认'}


def catalog(functions):
    result = {}
    for function in functions:
        _, rows = statements(function['code'])
        for row in rows:
            result[(function['evidence_id'], row['index'])] = row['code']
    return result


def validate(response, functions, fields=FIELDS, observed=None, sop=None):
    if not isinstance(response, dict) or set(response) != {'facts'} or not isinstance(response['facts'], dict):
        raise ValueError('Expected facts only; model verdicts are not accepted')
    if set(response['facts']) != set(fields):
        raise ValueError('Missing/unknown fact fields')
    observed = catalog(functions) if observed is None else observed
    output = {}
    for name, fact in response['facts'].items():
        if not isinstance(fact, dict) or fact.get('value') not in {'yes', 'no', 'unknown'}:
            raise ValueError('Fact must be yes/no/unknown')
        citations = fact.get('citations')
        if not isinstance(citations, list) or (fact['value'] != 'unknown' and not citations):
            raise ValueError('A definite fact requires statement citations')
        refs = []
        for ref in citations:
            if not isinstance(ref, dict) or type(ref.get('statement')) is not int:
                raise ValueError('Invalid statement reference')
            key = (ref.get('evidence_id'), ref['statement'])
            if key not in observed:
                raise ValueError(f'Citation is not an observed code statement: {key[0]} statement {key[1]}')
            refs.append({'evidence_id': key[0], 'statement': key[1], 'code': observed[key]})
        value = fact['value']
        if name == 'guard_effective' and value == 'yes' and not any(
                GUARD_EVIDENCE.search(masked(ref['code'])) for ref in refs):
            # A plain assignment does not by itself show an effective guard.
            value = 'unknown'
        output[name] = {'value': value, 'citations': refs}
    if sop:
        if output.get('input_controlled', {}).get('value') == 'yes' and sop.get('source_classification') not in {'external_direct'}:
            raise ValueError('SOP: input_controlled=yes requires direct request API evidence')
        if output.get('reachable', {}).get('value') == 'yes' and not sop.get('endpoint_mapped'):
            raise ValueError('SOP: reachable=yes requires an endpoint/handler mapping')
    return output


def grade(chain, facts, gaps, mappings=(), guard_policy='strict'):
    fields = fields_for(chain)
    values = {name: facts[name]['value'] for name in fields}
    relevant = relevant_gaps(chain, gaps)
    mapped_addresses = {str(m.get('handler_address', '')).lower()
                        for m in mappings if m.get('mapping_status') == 'found'}
    source_address = str(chain.get('source', {}).get('location', {}).get('function_address', '')).lower()
    static_path = bool(mapped_addresses) and source_address in mapped_addresses
    effective_reachable = values.get('reachable') == 'yes' or (values.get('reachable') == 'unknown' and static_path)
    guard = values.get('guard_effective')
    guard_basis = 'model'
    if guard == 'unknown' and guard_policy == 'absence_as_no' and static_path:
        guard = 'no'
        guard_basis = 'no_guard_evidence_policy'
    covered = set()
    if effective_reachable:
        covered.add('control_flow_not_proven')
    for field, reasons in FACT_GAP_COVERAGE.items():
        if values.get(field) == 'yes':
            covered |= reasons
    # A format-width note belongs to a memory chain; it must not block an
    # independent command-injection conclusion.
    non_memory_background = (set() if chain['sink']['api'] in MEMORY_SINKS
                             else {'formatted_output_bounds_unverified'})

    def is_background(gap):
        return ((gap.get('severity') or gap_severity(gap['reason'])) == 'background'
                or gap['reason'] in non_memory_background)

    blockers = [g for g in relevant if not is_background(g) and g['reason'] not in covered
                and g['reason'] not in {'environment_controllability_unverified'}]
    background = [g for g in relevant if is_background(g)]
    # Absence of a source-to-sink chain is never evidence of safety.
    if values['guard_effective'] == 'yes' and not blockers:
        status, reason = 'contradicted', 'Cited fact identifies an effective protection; manual verification pending'
    elif values['propagation'] == 'no' and not blockers:
        status, reason = 'contradicted', 'Cited fact refutes this candidate propagation; not whole-program safety'
    elif (chain['sink']['api'] in MEMORY_SINKS
          and all(values[n] == 'yes' for n in ('input_controlled', 'propagation', 'write_exceeds_capacity'))
          and effective_reachable
          and guard == 'no' and not blockers
          and chain['source']['kind'] == 'external_input_candidate'):
        status, reason = 'supported', 'Cited facts support a capacity-exceeding write; manual verification pending'
    elif (chain['sink']['api'] not in MEMORY_SINKS
          and all(values[n] == 'yes' for n in ('input_controlled', 'propagation', 'shell_execution'))
          and effective_reachable
          and guard == 'no' and not blockers
          and chain['source']['kind'] == 'external_input_candidate'
          and chain['sink']['api'] in COMMAND_SINKS):
        status, reason = 'supported', 'Static evidence conditions met; not a dynamically confirmed vulnerability'
    else:
        status, reason = 'insufficient_evidence', 'Unresolved facts, execution semantics, or extraction gaps'
    return {'status': status, 'reason': reason, 'facts': facts,
            'risk': risk_assessment(chain, facts, mappings),
            'reachability_basis': ('model' if values.get('reachable') == 'yes'
                                  else 'endpoint_mapping_plus_source_path' if static_path
                                  else 'unproven'),
            'guard_basis': guard_basis,
            'unresolved': [k for k, v in values.items() if v == 'unknown'],
            'blocking_gap_reasons': sorted({g['reason'] for g in blockers}),
            'background_gap_reasons': sorted({g['reason'] for g in background}),
            'covered_gap_reasons': sorted(covered & {g['reason'] for g in relevant}),
            'extraction_gap_ids': [g['id'] for g in blockers], 'manual_verification': 'pending'}
