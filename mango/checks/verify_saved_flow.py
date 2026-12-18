"""Replay saved real IDA evidence locally; no live IDA or model requests."""
import argparse
from pathlib import Path
import uuid
import agent
from mango.analysis.flow_analysis import Extractor


def replay(source, address, depth=2):
    state = agent.read_json(Path(source) / 'state.json')
    evidence = [e for e in state['evidence'] if e.get('ok')]
    bodies = {e['args']['address'].lower(): e for e in evidence if e['tool'] == 'decompile'}
    names = {e['args']['name']: e['result']['address'].lower() for e in evidence
             if e['tool'] == 'function_by_name' and isinstance(e.get('result'), dict)}

    def body(addr, name=None):
        e = bodies[addr.lower()]
        return {'address': addr, 'name': name or addr, 'code': e['result'], 'evidence_id': e['id']}

    def resolve(name):
        if name not in names or names[name] not in bodies:
            raise ValueError('Body not present in saved evidence: ' + name)
        return body(names[name], name)

    engine = Extractor(resolve, max_depth=depth)
    engine.analyze(body(address))
    return dict(engine.result(), validation_kind='replay_of_saved_real_ida',
                source_run=str(Path(source).resolve()), live_tools_called=False, model_called=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source')
    parser.add_argument('--address', required=True)
    args = parser.parse_args()
    result = replay(args.source, args.address)
    folder = agent.ROOT / 'runs' / ('flow-replay-' + uuid.uuid4().hex[:12])
    agent.save_json(folder / 'flow.json', result)
    print('Run directory:', folder)
    print('Chains:', len(result['chains']))
    from collections import Counter
    print('Sinks:', dict(Counter(c['sink']['api'] for c in result['chains'])))


if __name__ == '__main__':
    main()
