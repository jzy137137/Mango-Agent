import unittest

from mango.core import chain_schema


class TestChainSchema(unittest.TestCase):
    def test_derives_via_and_guard_lines(self):
        chain = {"source": {"api": "websGetVar", "kind": "external_input_candidate"},
                 "sink": {"api": "doSystemCmd", "arguments": ["fmt", "v2"], "argument_index": 1},
                 "guard": "if (x)\x00if (strlen(v2) > 8)"}
        out = chain_schema.normalize(chain)
        self.assertEqual(out["sink"]["via"], "v2")
        self.assertEqual(len(out["sink"]["guard_lines"]), 2)
        self.assertTrue(chain_schema.validate(out))

    def test_missing_via_is_reported(self):
        out = chain_schema.normalize({"source": {"api": "sub_2BA8C", "kind": "unknown"},
                                      "sink": {"api": "strcpy", "arguments": ["a", "b"]}})
        self.assertIn("sink.via", out["missing_schema_fields"])


if __name__ == "__main__":
    unittest.main()
