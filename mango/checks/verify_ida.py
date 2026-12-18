"""Real read-only IDA smoke test. Fixed queries, NO external model or Mango."""
import argparse
import json
import agent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary')
    parser.add_argument('--symbol', default='system', help='Existing function to inspect, default system')
    args = parser.parse_args()
    config = agent.read_json(agent.ROOT / 'config.json')
    ida = agent.IDA(config)
    run_dir, state = agent.start_exploration(args.binary, 'cmdi', 'local-smoke', ida, config)
    print('Run directory:', run_dir, flush=True)
    verification = {'real_ida': True, 'real_model': False, 'mango_used': False,
                    'vulnerability_verified': False, 'status': 'started'}

    def query(tool, params):
        decision = {'action': 'tools', 'requests': [
            {'tool': tool, 'args': params, 'reason': '固定本地接口验证，不是模型自主决策'}]}
        agent.save_json(run_dir / f'local-request-{state["round"] + 1}.json', decision)
        agent.apply_decision(state, decision, ida, config)
        agent.persist(run_dir, state, config)
        evidence = state['evidence'][-1]
        if not evidence['ok']:
            raise RuntimeError(str(evidence.get('error')))
        return evidence['result']

    try:
        symbol = query('function_by_name', {'name': args.symbol})
        query('strings', {'query': 'HTTP'})
        refs = query('xrefs', {'address': symbol['address']})
        caller = next((ref['function'] for ref in refs if ref.get('function')), None)
        if caller is None:
            raise RuntimeError('No containing caller for the selected symbol')
        query('decompile', {'address': caller['address']})
        finish = {'action': 'finish', 'status': 'insufficient_evidence',
                  'summary': '本地 IDA 函数、字符串、引用和伪代码接口验证完成；未运行外部模型，未核验漏洞。',
                  'evidence': [{'id': e['id'], 'claim': '只读接口返回成功；不代表存在漏洞'}
                               for e in state['evidence'] if e['ok']],
                  'findings': [], 'missing_evidence': ['真实模型自主决策及风险结论人工核验'],
                  'next_steps': ['获得证据外发授权后运行 API 自主分析，或使用文件交接模式']}
        agent.apply_decision(state, finish, ida, config)
        agent.persist(run_dir, state, config)
        verification.update(status='completed', tools=[e['tool'] for e in state['evidence']])
    except Exception as exc:
        verification.update(status='error', error=str(exc))
        raise
    finally:
        agent.save_json(run_dir / 'local-verification.json', verification)
        print(json.dumps(verification, ensure_ascii=False), flush=True)


if __name__ == '__main__':
    main()
