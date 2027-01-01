"""Synthetic ELF, IDA and model data only. No genuine vulnerability conclusions."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import agent
from mango.tools import batch_analysis as batcher


class FakeIDA:
    def __init__(self, sha):
        self.sha = sha
        self.calls = []
        self.fail_xref_once = False
        self.bad_pagination = False
        self.functions = [
            {'address': '0x1000', 'name': 'system', 'size': '0x10'},
            {'address': '0x1010', 'name': '.popen', 'size': '0x10'},
            {'address': '0x2000', 'name': 'SYNTHETIC_A', 'size': '0x50'},
            {'address': '0x2100', 'name': 'SYNTHETIC_B', 'size': '0x80'},
            {'address': '0x2200', 'name': 'SYNTHETIC_C', 'size': '0x20'}]

    def metadata(self):
        return {'sha256': self.sha}

    def execute(self, tool, args):
        self.calls.append((tool, args))
        if tool == 'functions':
            return {'data': self.functions, 'next_offset': 0 if self.bad_pagination else None}
        if tool == 'function_by_name':
            raise RuntimeError('Function not found')
        if tool == 'xrefs':
            if self.fail_xref_once:
                self.fail_xref_once = False
                raise RuntimeError('SYNTHETIC temporary transport failure')
            # Incorrect function.address is intentional: old plugins can return the callsite there.
            if args['address'] == '0x1000':
                refs = [('0x2010', 'SYNTHETIC_A'), ('0x2010', 'SYNTHETIC_A'),
                        ('0x2110', 'SYNTHETIC_B'), ('0x9000', 'NON_FUNCTION_DATA')]
            else:
                refs = [('0x2018', 'SYNTHETIC_A'), ('0x2204', 'SYNTHETIC_C')]
            return [{'address': address, 'type': 'code',
                     'function': {'address': address, 'name': name}} for address, name in refs]
        if tool == 'decompile':
            return 'SYNTHETIC pseudocode for ' + args['address']
        if tool == 'callers':
            return []
        raise ValueError(tool)


def synthetic_model(config, messages):
    packet = json.loads(messages[1]['content'])
    address = packet['candidate']['function']['address']
    if packet['round'] == 0 and not packet['finish_required']:
        return json.dumps({'action': 'tools', 'requests': [
            {'tool': 'callers', 'args': {'address': address}, 'reason': 'SYNTHETIC source query'}]})
    return json.dumps({'action': 'finish', 'status': 'insufficient_evidence',
        'summary': 'SYNTHETIC ONLY, needs manual review',
        'evidence': [{'id': 'E0001', 'claim': 'SYNTHETIC code observed'}],
        'findings': [{'title': 'SYNTHETIC candidate', 'address': address,
                      'status': 'insufficient_evidence',
                      'evidence': [{'id': 'E0001', 'claim': 'SYNTHETIC code observed'}],
                      'missing_evidence': ['real controllability']}],
        'missing_evidence': ['real validation'], 'next_steps': ['manual review']})


class TestBatch(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=agent.ROOT)
        self.root = Path(self.temp.name)
        self.binary = self.root / 'synthetic.elf'
        self.binary.write_bytes(b'\x7fELFSYNTHETIC-NOT-AN-EXECUTABLE')
        self.sha = hashlib.sha256(self.binary.read_bytes()).hexdigest()
        self.ida = FakeIDA(self.sha)
        self.config = {'max_evidence_chars': 12000, 'timeout_seconds': 2}
        self.limits = batcher.settings({}, max_candidates=1, rounds_per_candidate=3,
                                      tools_per_candidate=4, discovery_tools=20, total_tools=40)

    def tearDown(self):
        self.temp.cleanup()

    def prepare(self, sinks=None):
        return batcher.prepare(self.binary, 'cmdi', 'SYNTHETIC task', self.config, self.ida,
                               self.limits, ['system', 'popen'] if sinks is None else sinks, self.root)

    def run_batch(self, folder, batch, **kwargs):
        with patch.object(agent, 'model_settings'), patch.object(agent, 'model_request', side_effect=synthetic_model):
            batcher.run(folder, batch, self.ida, self.config, **kwargs)

    def test_discovery_deduplicates_and_resolves_real_function_starts(self):
        folder, batch = self.prepare()
        self.run_batch(folder, batch, collect_only=True)
        self.assertEqual(batch['discovery']['phase'], 'complete')
        self.assertEqual(batch['counts']['discovered'], 3)
        a = next(c for c in batch['candidates'] if c['function']['address'] == '0x2000')
        self.assertEqual(len(a['references']), 2)
        self.assertEqual({r['sink'] for r in a['references']}, {'system', 'popen'})
        self.assertEqual(batch['counts']['pending'], 3)
        self.assertFalse((folder / 'candidates').exists())

    def test_named_main_entry_is_seeded_without_a_direct_sink_reference(self):
        self.ida.functions.extend([
            {'address': '0x2300', 'name': 'SYNTHETIC_HANDLER_main', 'size': '0x30'},
            {'address': '0x2400', 'name': 'main', 'size': '0x20'},
            {'address': '0x2500', 'name': '__uClibc_main', 'size': '0x20'},
        ])
        folder, batch = self.prepare()
        self.run_batch(folder, batch, collect_only=True)
        self.assertEqual(batch['counts']['discovered'], 4)
        seeded = batch['discovery']['named_main_candidates']
        self.assertEqual([item['name'] for item in seeded],
                         ['SYNTHETIC_HANDLER_main'])
        candidate = next(c for c in batch['candidates']
                         if c['function']['name'] == 'SYNTHETIC_HANDLER_main')
        self.assertEqual(candidate['references'], [])
        self.assertTrue(any('*_main' in note for note in batch['discovery']['notes']))

    def test_unnamed_functions_are_valid_discovery_entries(self):
        self.ida.functions.append({'address': '0x2410', 'name': None, 'size': '0x10'})
        folder, batch = self.prepare()
        self.run_batch(folder, batch, collect_only=True)
        self.assertEqual(batch['counts']['discovered'], 3)
        self.assertTrue(any(f['address'] == '0x2410' for f in batch['discovery']['functions']))

    def test_sink_reference_inside_unnamed_function_is_kept_as_candidate(self):
        class UnnamedRefIDA(FakeIDA):
            def execute(self, tool, args):
                if tool == 'xrefs':
                    if args['address'] == '0x1000':
                        return [{'address': '0x2010', 'type': 'code',
                                 'function': {'address': '0x2010', 'name': 'SYNTHETIC_A'}},
                                {'address': '0x2304', 'type': 'code',
                                 'function': {'address': '0x2304', 'name': None}}]
                    return []
                return super().execute(tool, args)

        self.ida = UnnamedRefIDA(self.sha)
        self.ida.functions.append({'address': '0x2300', 'name': None, 'size': '0x40'})
        folder, batch = self.prepare()
        self.run_batch(folder, batch, collect_only=True)
        unnamed = next(c for c in batch['candidates']
                       if c['function']['address'] == '0x2300')
        self.assertIsNone(unnamed['function']['name'])
        self.assertEqual(unnamed['references'][0]['sink'], 'system')

    def test_quota_resume_and_report_keep_unchecked_candidates(self):
        folder, batch = self.prepare()
        self.run_batch(folder, batch)
        self.assertEqual(batch['counts']['processed'], 1)
        self.assertEqual(batch['counts']['pending'], 2)
        self.assertEqual(batch['status'], 'pending_candidates')
        first = next(c for c in batch['candidates'] if c['status'] == 'completed')
        first_calls = sum(t == 'decompile' and p['address'] == first['function']['address'] for t, p in self.ida.calls)
        # Read the on-disk state to exercise resume rather than retaining live state.
        batch = agent.read_json(folder / 'batch.json')
        self.run_batch(folder, batch, max_candidates=2)
        self.assertEqual(batch['status'], 'completed')
        self.assertEqual(batch['counts']['completed'], 3)
        self.assertEqual(batch['counts']['insufficient_evidence'], 3)
        self.assertEqual(batch['counts']['pending'], 0)
        self.assertEqual(first_calls, sum(t == 'decompile' and p['address'] == first['function']['address'] for t, p in self.ida.calls))
        self.assertEqual(agent.read_json(folder / 'report.json')['manual_verification'], 'pending')
        child = folder / 'candidates' / first['id']
        self.assertTrue((child / 'model-request-1.json').is_file())
        packet = json.loads(agent.read_json(child / 'model-request-1.json')[1]['content'])
        self.assertEqual(packet['candidate']['function']['address'], first['function']['address'])
        self.assertEqual(packet['task']['goal'], 'SYNTHETIC task')

    def test_per_candidate_budget_and_total_budget_are_separate(self):
        self.limits.update(total_tools=7, tools_per_candidate=2)
        folder, batch = self.prepare()
        self.run_batch(folder, batch, max_candidates=3)
        # 5 discovery queries (functions + 2 sink xrefs + 2 registration symbols)
        # plus 2 for one caller.
        self.assertEqual(batch['counts']['total_tools'], 7)
        self.assertEqual(batch['counts']['processed'], 1)
        self.assertEqual(batch['counts']['pending'], 2)
        self.assertEqual(batch['status'], 'total_budget_exhausted')

    def test_explicit_total_budget_extension_resumes_pending_work(self):
        self.limits.update(total_tools=5, tools_per_candidate=2)
        folder, batch = self.prepare()
        self.run_batch(folder, batch, max_candidates=3)
        with self.assertRaises(ValueError):
            batcher.extend_budget(folder, batch, 4)
        batcher.extend_budget(folder, batch, 20)
        self.run_batch(folder, batch, max_candidates=3)
        self.assertEqual(batch['counts']['processed'], 3)
        self.assertEqual(batch['status'], 'completed')
        self.assertEqual(batch['counts']['total_tools'], 14)  # discovery incl. 2 registration queries + 3 candidates
        self.assertEqual(batch['budget_changes'][0]['old'], 5)

    def test_transient_discovery_error_is_resumable_with_budget_accounting(self):
        folder, batch = self.prepare()
        self.ida.fail_xref_once = True
        with self.assertRaises(RuntimeError):
            self.run_batch(folder, batch, collect_only=True)
        self.assertEqual(batch['status'], 'error')
        self.run_batch(folder, batch, collect_only=True)
        self.assertEqual(batch['counts']['discovered'], 3)
        self.assertEqual(batch['discovery']['tool_calls'], 4)

    def test_interrupt_resumes_current_caller_without_replaying_queries(self):
        folder, batch = self.prepare()
        calls = 0
        def interrupting_model(config, messages):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise KeyboardInterrupt()
            return synthetic_model(config, messages)
        with patch.object(agent, 'model_settings'), patch.object(agent, 'model_request', side_effect=interrupting_model):
            with self.assertRaises(KeyboardInterrupt):
                batcher.run(folder, batch, self.ida, self.config)
        self.assertEqual(batch['status'], 'interrupted')
        first = batch['candidates'][0]
        self.assertEqual(first['tool_calls'], 2)
        self.run_batch(folder, batch)
        first = next(c for c in batch['candidates'] if c['id'] == first['id'])
        self.assertEqual(first['status'], 'completed')
        self.assertEqual(first['tool_calls'], 2)

    def test_changed_file_and_database_are_rejected_before_more_queries(self):
        folder, batch = self.prepare()
        self.binary.write_bytes(b'\x7fELFCHANGED')
        with self.assertRaises(ValueError):
            self.run_batch(folder, batch, collect_only=True)
        self.assertEqual(self.ida.calls, [])
        self.binary.write_bytes(b'\x7fELFSYNTHETIC-NOT-AN-EXECUTABLE')
        self.ida.sha = 'different'
        with self.assertRaises(ValueError):
            self.run_batch(folder, batch, collect_only=True)
        self.assertEqual(self.ida.calls, [])

    def test_missing_sink_is_recorded_not_a_safe_conclusion(self):
        folder, batch = self.prepare(['missing_symbol'])
        self.run_batch(folder, batch, collect_only=True)
        self.assertEqual(batch['status'], 'no_candidates')
        self.assertEqual(batch['counts']['discovered'], 0)
        self.assertTrue(batch['discovery']['notes'])
        self.assertIn('不保证全程序覆盖', (folder / 'report.md').read_text(encoding='utf-8'))

    def test_pagination_and_discovery_budget_stop_without_spinning(self):
        folder, batch = self.prepare()
        self.ida.bad_pagination = True
        with self.assertRaises(ValueError):
            self.run_batch(folder, batch, collect_only=True)
        self.assertEqual(batch['discovery']['tool_calls'], 1)

    def test_bad_limits_are_rejected(self):
        for overrides in ({'max_candidates': 0}, {'rounds_per_candidate': 1},
                          {'tools_per_candidate': True}, {'total_tools': -1}):
            with self.assertRaises(ValueError):
                batcher.settings({}, **overrides)

    def test_short_dot_prefixed_thunks_are_preserved_separately(self):
        self.ida.functions.append({'address': '0x9000', 'name': '.synthetic_thunk', 'size': '0x10'})
        folder, batch = self.prepare()
        self.run_batch(folder, batch, collect_only=True)
        self.assertEqual(batch['counts']['discovered'], 3)
        self.assertEqual(len(batch['discovery']['filtered_references']), 1)
        self.assertTrue(any('启发式过滤' in note for note in batch['discovery']['notes']))

    def test_same_batch_cannot_run_concurrently_and_lock_releases(self):
        folder, batch = self.prepare()
        with batcher.run_lock(folder):
            with self.assertRaises(RuntimeError):
                self.run_batch(folder, batch, collect_only=True)
        self.run_batch(folder, batch, collect_only=True)
        self.assertEqual(batch['discovery']['phase'], 'complete')

    def test_batch_outcome_cannot_move_to_another_caller(self):
        state = {'analysis_kind': 'autonomous', 'batch_candidate': True,
                 'candidate': {'function': {'address': '0x2000'}},
                 'evidence': [{'id': 'E0001', 'tool': 'decompile', 'args': {'address': '0x2000'}, 'ok': True}]}
        messages = [{}, {'content': json.dumps({'candidate': state['candidate'], 'round': 1, 'finish_required': True})}]
        finish = json.loads(synthetic_model({}, messages))
        finish['findings'][0]['address'] = '0x2100'
        with self.assertRaises(ValueError):
            agent.validate_finish(finish, state)


if __name__ == '__main__':
    unittest.main()
