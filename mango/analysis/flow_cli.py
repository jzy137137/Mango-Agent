"""Local-only IDA adapter; each lookup/decompilation uses the existing evidence budget."""
import hashlib
from pathlib import Path
import uuid
import agent
from mango.analysis.flow_analysis import Extractor


def run(args, config):
    agent.validate_address(args.address)
    if args.max_tools < 1:
        raise ValueError('max-tools must be positive')
    binary = Path(args.binary).resolve(strict=True)
    with binary.open('rb') as stream:
        if stream.read(4) != b'\x7fELF':
            raise ValueError('Expected ELF')
    sha = hashlib.sha256(binary.read_bytes()).hexdigest()
    ida = agent.IDA(config)
    agent.check_identity({'sha256': sha}, ida.metadata())
    ida.expected_sha256 = sha
    folder = agent.ROOT / 'runs' / ('flow-' + uuid.uuid4().hex[:12])
    folder.mkdir(parents=True)
    state = {'tool_calls': 0, 'seen': [], 'evidence': [], 'binary_sha256': sha,
             'binary': str(binary), 'status': 'running'}
    limits = dict(config, max_tool_calls=args.max_tools)
    cache = {}
    def persist():
        agent.save_json(folder / 'state.json', state)
        for evidence in state['evidence']:
            agent.save_json(folder / 'evidence' / (evidence['id'] + '.json'), evidence)
    def query(tool, params):
        evidence = agent.record(state, tool, params, '只读候选数据流提取', ida, limits)
        persist()
        if not evidence.get('ok'):
            raise RuntimeError(evidence.get('error', 'query failed'))
        return evidence
    def body(address, name):
        if address not in cache:
            evidence = query('decompile', {'address': address})
            if not isinstance(evidence['result'], str):
                raise ValueError('IDA pseudocode must be text')
            cache[address] = {'address': address, 'name': name, 'code': evidence['result'],
                              'evidence_id': evidence['id']}
        return cache[address]
    names = {}
    def resolve(name):
        if name not in names:
            evidence = query('function_by_name', {'name': name})
            function = evidence['result']
            names[name] = body(function['address'], function.get('name', name))
        return names[name]
    engine = Extractor(resolve, max_depth=args.depth, max_functions=args.max_functions)
    try:
        engine.analyze(body(args.address, args.address))
        result = engine.result()
        result.update(binary_sha256=sha, entry=args.address, tool_calls=state['tool_calls'])
        agent.save_json(folder / 'flow.json', result)
        state['status'] = 'completed_with_gaps' if result['breakpoints'] else 'completed'
        lines = ['# 候选数据流链（未判定漏洞）', '', f'- 查询次数：{state["tool_calls"]}',
                 f'- 候选链：{len(result["chains"])}', f'- 已记录断点：{len(result["breakpoints"])}',
                 '- 分析为有界文本级 may-flow，不证明路径可行或漏洞成立。', '']
        for index, chain in enumerate(result['chains'], 1):
            lines += [f'## 链 {index}', '', f'- 源：{chain["source"]["api"]}',
                      f'- 汇：{chain["sink"]["api"]}，参数下标 {chain["sink"]["argument_index"]}', '']
            for step in chain['propagation'] + [chain['sink']]:
                lines += [f'- {step.get("evidence_id")} / {step["function_address"]} / 语句 {step.get("index", "参数绑定")}：',
                          '```c', step.get('code', step.get('kind', '')), '```']
        lines += ['', '## 证据缺口', '']
        lines += [f'- {gap["reason"]}: {gap["detail"]}' for gap in result['breakpoints']]
        (folder / 'report.md').write_text('\n'.join(lines), encoding='utf-8')
    except Exception as exc:
        state.update(status='error', error=str(exc))
        agent.save_json(folder / 'partial-flow.json', engine.result())
        raise
    finally:
        persist()
        print('Run directory:', folder)
