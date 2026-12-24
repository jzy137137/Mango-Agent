import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import agent


class EvidencePinTest(unittest.TestCase):
    def test_candidate_essential_evidence_survives_truncation(self):
        cfg = agent.read_json(ROOT / 'config.ghidra.mock.json')
        ev = [
            {'id': 'E1', 'ok': True, 'tool': 'entry_role', 'args': {'name': 'cand'},
             'result': {'name': 'cand', 'role': {'role': 'handler'}}},
            {'id': 'E2', 'ok': True, 'tool': 'extract_chains', 'args': {'address': '0x1234'},
             'result': {'count': 1, 'chains': []}},
        ]
        for i in range(3, 40):
            ev.append({'id': f'E{i}', 'ok': True, 'tool': 'decompile',
                       'args': {'address': '0x999'}, 'result': 'x' * 1000})
        state = {
            'analysis_kind': 'autonomous', 'evidence': ev, 'round': 6, 'tool_calls': 25,
            'task': {'goal': '只分析候选函数 cand 0x1234'},
            'candidate': {'function': {'name': 'cand', 'address': '0x1234'}},
            'binary_sha256': '', 'bound_binary': '', 'limits': {}, 'stability_guard': False,
            'objective': 'fast', 'tool_allowlist': None, 'plugin_descriptions': [],
            'allow_mango': False, 'allow_online_tools': False, 'offline_mode': True,
            'offline_tools': False, 'discovery_mode': False,
        }
        packet = agent.request_packet(state, cfg)
        ids = [o.get('id') for o in packet['observations']]
        self.assertIn('E1', ids)
        self.assertIn('E2', ids)
        self.assertTrue(packet['omitted_evidence_ids'])


if __name__ == '__main__':
    unittest.main()
