import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import agent
from mango.tools.study_pipeline import Pipeline, select_auto_chains


class TestAutoChainSelection(unittest.TestCase):
    def test_statement_wins_when_present(self):
        chains = [{'source': {'api': 'websGetVar'}, 'sink': {'api': 'system'}}]
        selected, used = select_auto_chains(chains, [{'source': {}, 'sink': {}}])
        self.assertEqual(used, 'statement')
        self.assertIs(selected[0], chains[0])

    def test_hybrid_only_when_statement_has_no_chain(self):
        hybrid = [{'source': {'api': 'websGetVar'}, 'sink': {'api': 'strcpy'}}]
        selected, used = select_auto_chains([], hybrid)
        self.assertEqual(used, 'hybrid')
        self.assertEqual(selected, hybrid)

    def test_both_empty_is_not_hybrid(self):
        selected, used = select_auto_chains([], [])
        self.assertEqual((selected, used), ([], 'statement'))


class TestAutoPipeline(unittest.TestCase):
    def _fixture(self, temp):
        root = Path(temp)
        binary = root / 'fixture'
        binary.write_bytes(b'\x7fELFSYNTHETIC')
        sha = hashlib.sha256(binary.read_bytes()).hexdigest()

        class FakeIDA:
            def metadata(self):
                return {'sha256': sha}

            def execute(self, tool, args):
                if tool == 'decompile':
                    return ('void handler(void *wp){ char *x = websGetVar(wp,"v","");'
                            ' system(x); }')
                if tool in {'xrefs', 'callers'}:
                    return []
                raise ValueError('No function')

        return root, binary, FakeIDA()

    def test_auto_uses_statement_by_default(self):
        chain = {
            'source': {'api': 'websGetVar', 'kind': 'external_input_candidate'},
            'sink': {'function': 'handler', 'function_address': '0x1000',
                     'index': 1, 'code': 'system(x)', 'api': 'system'},
        }
        with tempfile.TemporaryDirectory(dir=agent.ROOT) as temp:
            root, binary, ida = self._fixture(temp)
            with patch.object(Pipeline, 'ctree_chains', return_value=[chain]) as statement, \
                    patch.object(Pipeline, 'backward_chains',
                                 side_effect=AssertionError('hybrid should not run')):
                pipeline = Pipeline(binary, '0x1000',
                                    {'max_evidence_chars': 12000,
                                     'chain_engine': 'auto'},
                                    ida, root / 'out', 8, 1, 4)
                report = pipeline.run()
            statement.assert_called_with(engine='statement')
            self.assertEqual(report['chain_engine'],
                             {'requested': 'auto', 'used': 'statement'})

    def test_auto_falls_back_to_hybrid_when_statement_empty(self):
        chain = {
            'source': {'api': 'websGetVar', 'kind': 'external_input_candidate'},
            'sink': {'function': 'handler', 'function_address': '0x1000',
                     'index': 1, 'code': 'strcpy(buf, x)', 'api': 'strcpy'},
            'memory_write': {'destination': {'capacity_status': 'unknown'}},
        }
        with tempfile.TemporaryDirectory(dir=agent.ROOT) as temp:
            root, binary, ida = self._fixture(temp)
            with patch.object(Pipeline, 'ctree_chains', return_value=[]), \
                    patch.object(Pipeline, 'merge_chain_engines', return_value=[chain]):
                pipeline = Pipeline(binary, '0x1000',
                                    {'max_evidence_chars': 12000,
                                     'chain_engine': 'auto'},
                                    ida, root / 'out', 8, 1, 4)
                report = pipeline.run()
            self.assertEqual(report['chain_engine'],
                             {'requested': 'auto', 'used': 'hybrid'})


if __name__ == '__main__':
    unittest.main()
