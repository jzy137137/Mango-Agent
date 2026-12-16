"""Evidence class labels: local evidence vs tool-reported hints."""
import unittest

import agent


class FakeIDA:
    def execute(self, tool, args):
        if tool == 'decompile':
            return 'int main() {}'
        if tool == 'firmware_profile':
            return {'id': 'fake', 'hint_only': True}
        if tool.startswith('plugin.'):
            return {'plugin': 'fwmap', 'tool': 'm2',
                    'result': {'ok': True, 'hint_only': True,
                               'evidence_class': 'tool_reported'}}
        raise AssertionError(tool)


class TestEvidenceClasses(unittest.TestCase):
    def setUp(self):
        self.state = {'seen': [], 'tool_calls': 0, 'evidence': []}
        self.config = {'max_tool_calls': 10}

    def test_local_and_external_evidence_are_labelled(self):
        local = agent.record(self.state, 'decompile', {'address': '0x1000'},
                             'seed', FakeIDA(), self.config)
        profile = agent.record(self.state, 'firmware_profile', {}, 'context',
                               FakeIDA(), self.config)
        plugin = agent.record(self.state, 'plugin.fwmap.m2', {'binary': 'x'},
                              'discovery', FakeIDA(), self.config)
        self.assertEqual(local['evidence_class'], 'local_evidence')
        self.assertEqual(profile['evidence_class'], 'tool_reported')
        self.assertEqual(plugin['evidence_class'], 'tool_reported')

    def test_hint_classifier(self):
        self.assertTrue(agent._is_hint_evidence(
            {'tool': 'plugin.fwmap.m2', 'evidence_class': 'tool_reported'}))
        self.assertTrue(agent._is_hint_evidence(
            {'tool': 'firmware_profile', 'result': {'hint_only': True}}))
        self.assertFalse(agent._is_hint_evidence(
            {'tool': 'decompile', 'evidence_class': 'local_evidence', 'result': 'code'}))

    def test_complete_result_allows_finish_without_local_chain_tools(self):
        complete = {'id': 'E0001', 'ok': True, 'tool': 'plugin.fwmap.run',
                    'evidence_class': 'tool_reported',
                    'result': {'plugin': 'fwmap', 'tool': 'run',
                               'result': {'ok': True, 'content_mode': 'complete',
                                          'hint_only': True}}}
        state = {'stability_guard': True, 'analysis_kind': 'autonomous',
                 'evidence': [complete]}
        decision = {'status': 'insufficient_evidence', 'summary': 'tool_reported only',
                    'evidence': [], 'missing_evidence': [], 'findings': []}
        agent.validate_finish(decision, state)

        detail = {'id': 'E0002', 'ok': True, 'tool': 'plugin.fwmap.m2',
                  'result': {'plugin': 'fwmap', 'tool': 'm2',
                             'result': {'ok': True, 'content_mode': 'detail',
                                        'hint_only': True}}}
        with self.assertRaises(ValueError):
            agent.validate_finish(decision, {'stability_guard': True,
                                             'analysis_kind': 'autonomous',
                                             'evidence': [detail]})


if __name__ == '__main__':
    unittest.main()
