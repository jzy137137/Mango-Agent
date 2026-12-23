import json
import unittest
from pathlib import Path

from tools import collect_blind_candidates as cbc

ROOT = Path(__file__).resolve().parent


class FakeIDA:
    def __init__(self):
        self.calls = []

    def execute(self, tool, args):
        self.calls.append((tool, args))
        if tool == 'candidate_queue':
            if args['offset'] == 0:
                return {'candidates': [
                    {'address': '0x10', 'name': 'a', 'sinks': ['sprintf']},
                    {'address': '0x20', 'name': 'b', 'sinks': ['strcpy', 'sscanf']},
                ], 'next_offset': 2}
            return {'candidates': [
                {'address': '0x30', 'name': 'c', 'sinks': ['doSystemCmd']},
            ], 'next_offset': None}
        if tool == 'entry_role':
            roles = {'a': 'handler', 'b': 'handler_callee', 'c': 'unreachable'}
            return {'role': {'role': roles[args['name']], 'confidence': 'medium'}}
        raise AssertionError(tool)


class CollectBlindCandidatesTest(unittest.TestCase):
    def test_pages_and_roles(self):
        ida = FakeIDA()
        rows = cbc.collect(ida, focus='general')
        self.assertEqual(len(rows), 3)
        self.assertEqual([r['address'] for r in rows], ['0x10', '0x20', '0x30'])
        self.assertEqual([r['role'] for r in rows], ['handler', 'handler_callee', 'unreachable'])
        self.assertEqual(rows[1]['sinks'], ['strcpy', 'sscanf'])
        cq = [c for c in ida.calls if c[0] == 'candidate_queue']
        self.assertEqual([c[1]['offset'] for c in cq], [0, 2])


class AC20ManifestTest(unittest.TestCase):
    def test_truth19_and_negatives10(self):
        truth = json.loads((ROOT / 'bench' / 'ac20-truth19-20261223.json').read_text(encoding='utf-8'))
        neg = json.loads((ROOT / 'bench' / 'ac20-negatives10-20261223.json').read_text(encoding='utf-8'))
        self.assertEqual(len(truth['cases']), 19)
        self.assertEqual(len(neg['cases']), 10)
        self.assertEqual(sum(1 for c in truth['cases'] if c['label'] == 'cmdi'), 1)
        self.assertEqual(sum(1 for c in truth['cases'] if c['label'] == 'overflow'), 18)
        self.assertEqual(sum(1 for c in neg['cases'] if c['original_label'] == 'negative'), 2)
        self.assertEqual(sum(1 for c in neg['cases'] if c['original_label'] == 'non_truth'), 8)
        self.assertEqual(len({c['address'] for c in truth['cases']}), 19)
        self.assertEqual(len({c['address'] for c in neg['cases']}), 10)
        self.assertNotIn('CVE-9091', [c.get('cve') for c in truth['cases']])


if __name__ == '__main__':
    unittest.main()
