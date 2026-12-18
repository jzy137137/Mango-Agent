import unittest

from mango.rules import keep_rules
import m3_import


class TestM3Import(unittest.TestCase):
    def test_converts_chain_and_preserves_evidence(self):
        row = {"address": "0000b04d4", "source_api": "FUN_0002ba8c",
               "source_param": "data", "sink": "FUN_000b00fc",
               "sink_category": "", "sink_args": "local_24,local_28",
               "via": "local_24", "guard": "if (x)\x00if (y)",
               "weak": False, "induced_sink": True, "induced_source": True,
               "bounded_copy": False, "hops": 1}
        chain = m3_import.to_chain(row)
        self.assertEqual(chain["sink"]["api"], "FUN_000b00fc")
        self.assertEqual(chain["sink"]["arguments"], ["local_24", "local_28"])
        self.assertEqual(len(chain["sink"]["guard_lines"]), 2)
        self.assertTrue(chain["m3"]["induced_sink"])

    def test_induced_sink_is_dangerous_for_keep(self):
        chain = m3_import.to_chain({"address": "0xb04d4", "source_api": "FUN_0002ba8c",
                                    "sink": "FUN_000b00fc", "sink_args": "a,b",
                                    "via": "a", "induced_sink": True,
                                    "induced_source": True, "weak": False})
        self.assertEqual(keep_rules.classify(chain)[0], "keep")
