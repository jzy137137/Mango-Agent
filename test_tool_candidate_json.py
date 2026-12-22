"""Tests for validating toolsearch candidate cards outside the curated index."""
import json
import tempfile
import unittest
from pathlib import Path

from agent_layer import tool_validation

ROOT = Path(__file__).parent
CARD = ROOT / 'bench' / 'tool-search-candidates' / 'firmware-auditor.json'


class TestToolCandidateJson(unittest.TestCase):
    def test_load_candidate_card(self):
        entry = tool_validation.load_candidate(CARD)
        self.assertEqual(entry['id'], 'firmware-auditor')
        self.assertEqual(entry['repo'], 'https://github.com/RichJJ98/firmware-auditor')
        self.assertEqual(entry['safety'], 'local_read_only_static')
        self.assertIn('unknown', entry['license'])

    def test_reject_bad_schema_and_unsafe_id(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / 'bad.json'
            bad.write_text(json.dumps({'schema': 'x', 'id': 'demo',
                                       'name': 'demo', 'repo': 'https://github.com/a/b'}), encoding='utf-8')
            with self.assertRaises(ValueError):
                tool_validation.load_candidate(bad)
            bad.write_text(json.dumps({'schema': 'tool-search-candidate/1',
                                       'id': '../escape', 'name': 'demo',
                                       'repo': 'https://github.com/a/b'}), encoding='utf-8')
            with self.assertRaises(ValueError):
                tool_validation.load_candidate(bad)
            bad.write_text(json.dumps({'schema': 'tool-search-candidate/1',
                                       'id': 'demo', 'name': 'demo',
                                       'repo': 'http://127.0.0.1/repo'}), encoding='utf-8')
            with self.assertRaises(ValueError):
                tool_validation.load_candidate(bad)

    def test_candidate_plan_is_dry_run(self):
        entry = tool_validation.load_candidate(CARD)
        with tempfile.TemporaryDirectory() as tmp:
            sandbox = Path(tmp) / 'sandbox'
            plan = tool_validation.validate_candidate(entry, sandbox_root=sandbox)
            self.assertEqual(plan['status'], 'plan_only')
            self.assertEqual(plan['tool'], 'firmware-auditor')
            self.assertEqual(plan['repo'], 'https://github.com/RichJJ98/firmware-auditor')
            self.assertFalse((sandbox / 'firmware-auditor').exists())


if __name__ == '__main__':
    unittest.main()
