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


if __name__ == '__main__':
    unittest.main()
