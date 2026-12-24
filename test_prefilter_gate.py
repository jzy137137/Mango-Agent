import unittest

from tools import prefilter_gate as pg


class FakeIDA:
    def __init__(self, chain_count=1, role='handler', sha='a' * 64, fail=False,
                 external=True, source_classes=None, config_cmdi=False):
        self.chain_count = chain_count
        self.role = role
        self.sha = sha
        self.fail = fail
        self.external = external
        self.config_cmdi = config_cmdi
        self.source_classes = source_classes if source_classes is not None else {}

    def metadata(self):
        return {'sha256': self.sha}

    def execute(self, tool, args):
        if self.fail:
            raise RuntimeError('boom')
        if tool == 'extract_chains':
            chains = []
            if self.chain_count:
                if self.external:
                    chains.append({'source': {'kind': 'external_input_candidate'}})
                if self.config_cmdi:
                    chains.append({'source': {'kind': 'configuration_unverified'},
                                   'sink': {'sink_category': 'ci', 'api': 'doSystemCmd'}})
            return {'count': self.chain_count, 'chains': chains,
                    'source_classes': self.source_classes}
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

    def test_skip_when_no_request_source(self):
        g = pg.evaluate(FakeIDA(chain_count=2, role='handler', external=False),
                        name='x', address='0x1')
        self.assertTrue(g['skip'])
        self.assertEqual(g['reason'], 'no_request_source')
        g2 = pg.evaluate(FakeIDA(chain_count=2, role='handler', external=False,
                                 source_classes={'FUN_x': 'request_getter'}),
                         name='x', address='0x1')
        self.assertFalse(g2['skip'])

    def test_fail_open_on_error_or_sha_mismatch(self):
        g = pg.evaluate(FakeIDA(fail=True), name='x', address='0x1')
        self.assertFalse(g['skip'])
        self.assertTrue(g['can_support'])
        g2 = pg.evaluate(FakeIDA(sha='b' * 64), name='x', address='0x1', expected_sha256='a' * 64)
        self.assertFalse(g2['skip'])
        self.assertEqual(g2['reason'], 'metadata_sha_mismatch')

    def test_config_cmdi_only_with_policy(self):
        g = pg.evaluate(FakeIDA(chain_count=1, external=False, config_cmdi=True),
                        name='x', address='0x1')
        self.assertTrue(g['skip'])
        self.assertEqual(g['reason'], 'no_request_source')
        g2 = pg.evaluate(FakeIDA(chain_count=1, external=False, config_cmdi=True),
                         name='x', address='0x1', allow_config_cmdi=True)
        self.assertFalse(g2['skip'])
        self.assertTrue(g2['can_support'])


if __name__ == '__main__':
    unittest.main()
