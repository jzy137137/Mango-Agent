import unittest

import ctree_taint


class FakeIDA:
    def execute(self, tool, args):
        if tool == "decompiler_info":
            return {"lvars": [{"name": "v2", "type": "char *"}],
                    "lines": [{"line": 0, "text": "v2 = sub_2BA8C(...)"},
                              {"line": 1, "text": "doSystemCmd(\"x %s\", v2)"}]}
        if tool == "def_use":
            return {"events": [
                {"event": "assign", "address": "0x1", "lvar": "v2"},
                {"event": "call", "address": "0x2",
                 "callee": "\x01(00000005\x01\x08doSystemCmd\x02\x08",
                 "args": [{"lvar": "v2"}]}]}
        raise AssertionError(tool)


class TestCtreeTaint(unittest.TestCase):
    def test_clean_name(self):
        self.assertEqual(ctree_taint.clean_name(
            "\x01(00000005\x01\x08doSystemCmd\x02\x08"), "doSystemCmd")

    def test_ctree_chain(self):
        rows = ctree_taint.analyze(FakeIDA(), "0x1000")
        self.assertTrue(rows)
        self.assertEqual(rows[0]["source"]["api"], "sub_2BA8C")
        self.assertEqual(rows[0]["sink"]["api"], "doSystemCmd")
        self.assertEqual(rows[0]["sink"]["via"], "v2")


if __name__ == "__main__":
    unittest.main()
