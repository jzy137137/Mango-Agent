"""Entry-chain reachability checks. All observations here are synthetic."""
import unittest

import entry_chain


class FakeIDA:
    """Minimal stand-in for agent.IDA: name -> address, xrefs, decompiled text."""

    def __init__(self):
        self.addresses = {"formSetX": "0x1000", "sub_help": "0x2000",
                          "sub_orphan": "0x4000", "sub_reg": "0x3000",
                          "formSetY": "0x5000"}
        self.xrefs = {
            "0x1000": [{"type": "data", "address": "0x3004",
                        "function": {"name": "sub_reg", "address": "0x3000"}}],
            "0x2000": [{"type": "code", "address": "0x1010",
                        "function": {"name": "formSetX", "address": "0x1000"}}],
            "0x4000": [],
            "0x3000": [],
            "0x5000": [{"type": "data", "address": "0x3008",
                        "function": {"name": "sub_reg", "address": "0x3000"}}],
        }
        self.code = {
            "0x3000": ('/* line: 0 */ int sub_reg()\n{\n'
                       '  sub_171EC("SetX", (int)formSetX);\n'
                       '  websFormDefine("SetY", formSetY);\n}\n'),
        }

    def execute(self, tool, args):
        if tool == "function_by_name":
            address = self.addresses.get(args["name"])
            return {"address": address} if address else {}
        if tool == "xrefs":
            return self.xrefs.get(args["address"], [])
        if tool == "decompile":
            return self.code.get(args["address"], "")
        raise AssertionError(tool)


class TestEntryChain(unittest.TestCase):
    def setUp(self):
        self.ida = FakeIDA()

    def test_registered_handler_is_reachable(self):
        self.assertTrue(entry_chain.registered(self.ida, "formSetX"))
        self.assertTrue(entry_chain.reachable(self.ida, "formSetX", "0x1000"))

    def test_registered_handler_without_cast_is_reachable(self):
        self.assertTrue(entry_chain.registered(self.ida, "formSetY"))
        self.assertEqual(entry_chain.role(self.ida, "formSetY", "0x5000")["role"],
                         "handler")

    def test_helper_called_by_registered_handler_is_reachable(self):
        self.assertFalse(entry_chain.registered(self.ida, "sub_help"))
        self.assertTrue(entry_chain.reachable(self.ida, "sub_help", "0x2000"))

    def test_function_without_callers_is_not_reachable(self):
        self.assertFalse(entry_chain.reachable(self.ida, "sub_orphan", "0x4000"))

    def test_deep_chain_can_be_limited(self):
        # depth=0 only trusts registration, not caller chains.
        self.assertFalse(entry_chain.reachable(self.ida, "sub_help", "0x2000", depth=0))


if __name__ == "__main__":
    unittest.main()
