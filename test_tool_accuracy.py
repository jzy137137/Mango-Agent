import unittest

from agent_layer import tool_accuracy


class ToolAccuracyTest(unittest.TestCase):
    def _evidence(self):
        return [
            {'tool': 'plugin.toolsearch.search', 'args': {'query': 'firmware', 'online': False}, 'ok': True},
            {'tool': 'plugin.fwsift.scan', 'args': {'rootfs': 'D:\\rootfs'}, 'ok': True},
        ]

    def test_full_pass_and_precision(self):
        labels = {
            'allowed_tools': ['plugin.toolsearch.search', 'plugin.fwsift.scan',
                              'plugin.firmware-auditor.scan'],
            'expected_tools_all': ['plugin.toolsearch.search'],
            'expected_tools_any': ['plugin.fwsift.scan', 'plugin.firmware-auditor.scan'],
            'arg_checks': [
                {'tool': 'plugin.toolsearch.search', 'field': 'query', 'nonempty': True},
                {'any_of': [
                    {'tool': 'plugin.fwsift.scan', 'field': 'rootfs', 'equals': 'D:\\rootfs'},
                    {'tool': 'plugin.firmware-auditor.scan', 'field': 'rootfs', 'equals': 'D:\\rootfs'},
                ]},
            ],
        }
        result = tool_accuracy.evaluate(
            labels, ['plugin.toolsearch.search', 'plugin.fwsift.scan'], self._evidence(),
            status='completed', json_valid_rate=1.0, failed_tools=0, gate_rejections=0)
        self.assertEqual(result['tool_precision'], 1.0)
        self.assertEqual(result['required_tool_recall'], 1.0)
        self.assertEqual(result['arg_accuracy'], 1.0)
        self.assertTrue(result['any_of_hit'])
        self.assertTrue(result['pass_at_1'])
        self.assertTrue(result['protocol_pass'])

    def test_missing_required_tool_and_forbidden(self):
        labels = {
            'allowed_tools': ['plugin.toolsearch.search', 'plugin.fwsift.scan'],
            'expected_tools_all': ['plugin.toolsearch.search'],
            'forbidden_tools': ['plugin.fwsift.scan'],
            'arg_checks': [],
        }
        result = tool_accuracy.evaluate(
            labels, ['plugin.toolsearch.search', 'plugin.fwsift.scan'],
            self._evidence(), status='completed', json_valid_rate=1.0)
        self.assertTrue(result['any_of_hit'] is None)
        self.assertTrue(result['required_tool_recall'] == 1.0)
        self.assertEqual(result['forbidden_tools_hit'], ['plugin.fwsift.scan'])
        self.assertFalse(result['pass_at_1'])

    def test_arg_and_protocol_failures(self):
        labels = {
            'allowed_tools': ['plugin.toolsearch.search'],
            'expected_tools_all': ['plugin.toolsearch.search'],
            'arg_checks': [{'tool': 'plugin.toolsearch.search', 'field': 'query',
                            'nonempty': True}],
        }
        evidence = [{'tool': 'plugin.toolsearch.search', 'args': {'query': ''}, 'ok': True}]
        result = tool_accuracy.evaluate(
            labels, ['plugin.toolsearch.search'], evidence,
            status='budget_exhausted', json_valid_rate=0.5, failed_tools=1, gate_rejections=2)
        self.assertEqual(result['arg_accuracy'], 0.0)
        self.assertFalse(result['pass_at_1'])
        self.assertFalse(result['protocol_pass'])
        self.assertFalse(result['criteria']['completed'])
        self.assertFalse(result['criteria']['json_first_pass'])

    def test_summarize(self):
        rows = [
            tool_accuracy.evaluate({'expected_tools_all': ['a']}, ['a'], [], status='completed',
                                   json_valid_rate=1.0),
            tool_accuracy.evaluate({'expected_tools_all': ['a']}, ['b'], [], status='completed',
                                   json_valid_rate=1.0),
        ]
        summary = tool_accuracy.summarize([r for r in rows])
        self.assertEqual(summary['tasks'], 2)
        self.assertEqual(summary['pass_at_1_rate'], 0.5)
        self.assertEqual(summary['mean_required_tool_recall'], 0.5)


if __name__ == '__main__':
    unittest.main()
