import json
import tempfile
import unittest
from pathlib import Path

from tools import collect_blind_candidates as cbc


class FakeIDA:
    def execute(self, tool, args):
        assert tool == 'entry_role'
        return {'role': {'role': 'handler'}}


class EnrichHandlersTest(unittest.TestCase):
    def test_appends_missing_handlers(self):
        rows = [{'address': '0x100', 'name': 'known', 'role': 'handler', 'sinks': []}]
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'handlers.json'
            p.write_text(json.dumps({'handlers': {
                '0x100': {'name': 'known'},
                '0x200': {'name': 'missing_handler'},
                '0x300': {'name': 'handler_callee'},
            }}), encoding='utf-8')
            out, added = cbc.enrich_with_handlers(FakeIDA(), rows, p)
        self.assertEqual(len(out), 3)
        self.assertEqual([x['name'] for x in added], ['missing_handler', 'handler_callee'])
        self.assertEqual(added[0]['source'], 'handler-map')
        self.assertEqual(added[0]['role'], 'handler')


if __name__ == '__main__':
    unittest.main()
