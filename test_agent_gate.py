"""Gate address-observation tests."""
import unittest

from agent_layer import gate


class TestAgentGateObservation(unittest.TestCase):
    def test_function_name_hex_is_observed(self):
        state = {'evidence': [{'ok': True, 'args': {},
                               'result': {'chains': [{'sink': {'helper': 'sub_2BA8C'}},
                                                     {'source': {'api': 'FUN_00408850'}}]}}],
                 'seen': []}
        observed = gate.observed_addresses(state)
        self.assertIn(0x2BA8C, observed)
        self.assertIn(0x408850, observed)

    def test_helper_address_from_name_is_allowed(self):
        state = {'evidence': [{'ok': True, 'args': {},
                               'result': {'chains': [{'sink': {'helper': 'sub_2BA8C'}}]}}],
                 'seen': []}
        config = {'agent_gate_scope': 'observed'}
        self.assertIsNone(gate.check_request(
            state, {'tool': 'decompile', 'args': {'address': '0x2ba8c'}}, None, config))
        rejected = gate.check_request(
            state, {'tool': 'decompile', 'args': {'address': '0x123456'}}, None, config)
        self.assertEqual(rejected['reason'], 'address_not_observed')


if __name__ == '__main__':
    unittest.main()
