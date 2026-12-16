"""Synthetic checks for fwmap/Ghidra to IDA address alignment."""
import unittest

from agent_layer import fwmap_alignment


class FakeIDA:
    def __init__(self, functions):
        self.functions = functions

    def execute(self, tool, args):
        if tool != 'function_at':
            raise AssertionError(tool)
        value = self.functions.get(args['address'])
        if value is None:
            raise ValueError('not found')
        return value


class TestFwmapAlignment(unittest.TestCase):
    def test_same_entity_handles_prefix_difference(self):
        self.assertTrue(fwmap_alignment._same_entity('FUN_00484be0', 'sub_484BE0'))
        self.assertTrue(fwmap_alignment._same_entity('formSetX', 'formSetX'))
        self.assertFalse(fwmap_alignment._same_entity('FUN_00484be0', 'sub_484BF0'))

    def test_mixed_alignment_is_reported(self):
        ida = FakeIDA({'0x1000': {'address': '0x1000', 'name': 'sub_1000'},
                       '0x2000': {'address': '0x2000', 'name': 'sub_2000'},
                       '0x5000': {'address': '0x5000', 'name': 'formX'}})
        endpoints = [
            {'uri': '/a', 'address': '0x1000', 'function': 'FUN_001000'},
            {'uri': '/b', 'address': '0x2000', 'function': 'FUN_003000'},
            {'uri': '/c', 'address': '0x4000', 'function': 'FUN_004000'},
            {'uri': '/d', 'address': '0x5000', 'function': 'FUN_005000',
             'handler_name': 'formX'},
        ]
        report = fwmap_alignment.compare_endpoints(endpoints, ida)
        self.assertEqual(report['alignment'], 'mismatch')
        self.assertEqual(report['summary']['match'], 2)
        self.assertEqual(report['summary']['mismatch'], 1)
        self.assertEqual(report['summary']['unresolved'], 1)

    def test_all_matching_endpoints_are_aligned(self):
        ida = FakeIDA({'0x1000': {'address': '0x1000', 'name': 'sub_1000'},
                       '0x2000': {'address': '0x2000', 'name': 'sub_2000'}})
        endpoints = [
            {'uri': '/a', 'address': '0x1000', 'function': 'FUN_001000'},
            {'uri': '/b', 'address': '0x2000', 'function': 'sub_2000'},
        ]
        report = fwmap_alignment.compare_endpoints(endpoints, ida)
        self.assertEqual(report['alignment'], 'aligned')

    def test_empty_endpoints_are_unverified(self):
        report = fwmap_alignment.compare_endpoints([], FakeIDA({}))
        self.assertEqual(report['alignment'], 'unverified')


if __name__ == '__main__':
    unittest.main()
