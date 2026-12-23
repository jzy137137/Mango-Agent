import unittest

from tools import prefilter_gate as pg


class FakeIDA:
    def __init__(self, chain_count=1, role='handler', sha='a' * 64, fail=False):
        self.chain_count = chain_count
        self.role = role
        self.sha = sha
        self.fail = fail

    def metadata(self):
        return {'sha256': self.sha}

    def execute(self, tool, args):
        if self.fail:
            raise RuntimeError('boom')
        if tool == 'extract_chains':
            return {'count': self.chain_count, 'chains': []}
        if tool == 'entry_role':
            return {'role': {'role': self.role}}
        raise AssertionError(tool)


class PrefilterGateTest(unittest.TestCase):
    def test_skip_when_no_chain(self):
        g = pg.evaluate(FakeIDA(chain_count=0, role='handler'), name='x', address='0x1')
        self.assertTrue(g['skip'])
        self.assertFalse(g['can_support'])
        self.assertEqual(g['reason'], 'no_chain')

    def test_skip_when_not_handler(self):
        g = pg.evaluate(FakeIDA(chain_count=1, role='handler_callee'), name='x', address='0x1')
        self.assertTrue(g['skip'])
        self.assertTrue(g['reason'].startswith('not_handler'))

    def test_eligible_chain_and_handler(self):
        g = pg.evaluate(FakeIDA(chain_count=2, role='handler'), name='x', address='0x1')
        self.assertFalse(g['skip'])
        self.assertTrue(g['can_support'])

    def test_fail_open_on_error_or_sha_mismatch(self):
        g = pg.evaluate(FakeIDA(fail=True), name='x', address='0x1')
        self.assertFalse(g['skip'])
        self.assertTrue(g['can_support'])
        g2 = pg.evaluate(FakeIDA(sha='b' * 64), name='x', address='0x1', expected_sha256='a' * 64)
        self.assertFalse(g2['skip'])
        self.assertEqual(g2['reason'], 'metadata_sha_mismatch')


if __name__ == '__main__':
    unittest.main()
