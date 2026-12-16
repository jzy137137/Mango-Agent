"""Entry-chain reachability checks. All observations here are synthetic."""
import unittest

import entry_chain


class FakeIDA:
    """Minimal stand-in for agent.IDA: name -> address, xrefs, decompiled text."""

    def __init__(self):
        self.addresses = {"formSetX": "0x1000", "sub_help": "0x2000",
                          "sub_orphan": "0x4000", "sub_reg": "0x3000"}
        self.xrefs = {
            "0x1000": [{"type": "data", "address": "0x3004",
                        "function": {"name": "sub_reg", "address": "0x3000"}}],
            "0x2000": [{"type": "code", "address": "0x1010",
                        "function": {"name": "formSetX", "address": "0x1000"}}],
            "0x4000": [],
            "0x3000": [],
        }
        self.code = {
            "0x3000": '/* line: 0 */ int sub_reg()\n{\n  sub_171EC("SetX", (int)formSetX);\n}\n',
        }

    def execute(self, tool, args):
        if tool == "function_by_name":
            address = self.addresses.get(args["name"])
            return {"address": address} if address else {}
        if tool == "xrefs":
            return self.xrefs.get(args["address"], [])
        if tool == "decompile":
            return self.code.get(args["address"], "")
        if tool == "strings":
            return {"data": [{"address": hex(0x9000 + index), "string": f"/goform/Route{index}"}
                             for index in range(6)]}
        raise AssertionError(tool)


class TestEntryChain(unittest.TestCase):
    def setUp(self):
        self.ida = FakeIDA()

    def test_registered_handler_is_reachable(self):
        self.assertTrue(entry_chain.registered(self.ida, "formSetX"))
        self.assertTrue(entry_chain.reachable(self.ida, "formSetX", "0x1000"))

    def test_helper_called_by_registered_handler_is_reachable(self):
        self.assertFalse(entry_chain.registered(self.ida, "sub_help"))
        self.assertTrue(entry_chain.reachable(self.ida, "sub_help", "0x2000"))

    def test_function_without_callers_is_not_reachable(self):
        self.assertFalse(entry_chain.reachable(self.ida, "sub_orphan", "0x4000"))

    def test_deep_chain_can_be_limited(self):
        # depth=0 only trusts registration, not caller chains.
        self.assertFalse(entry_chain.reachable(self.ida, "sub_help", "0x2000", depth=0))

    def test_websformdefine_registration_without_int_cast(self):
        ida = FakeIDA()
        ida.addresses["formGetLoginInfo"] = "0x5000"
        ida.xrefs["0x5000"] = [
            {"type": "data", "address": "0x6000",
             "function": {"name": "formDefineTendDa", "address": "0x6000"}}]
        ida.code["0x6000"] = 'websFormDefine("getLoginInfo", formGetLoginInfo);'
        self.assertTrue(entry_chain.registered(ida, "formGetLoginInfo"))
        position = entry_chain.role(ida, "formGetLoginInfo")
        self.assertEqual(position["role"], "handler")
        self.assertEqual(position["strategy"], "registration")

    def test_int_cast_registration_with_route_strings(self):
        ida = FakeIDA()
        ida.addresses["R7WebsSecurityHandler"] = "0x8000"
        ida.xrefs["0x8000"] = [
            {"type": "data", "address": "0x8100",
             "function": {"name": "register_routes", "address": "0x8100"}}]
        ida.code["0x8100"] = (
            'sub_179A8(byte_DC618, 0u, 0, (int)R7WebsSecurityHandler, 1);\n'
            'sub_179A8("/goform", 0u, 0, (int)websFormHandler, 0);')
        self.assertTrue(entry_chain.registered(ida, "R7WebsSecurityHandler"))

    def test_strcmp_chain_dispatcher_call_is_reachable(self):
        ida = FakeIDA()
        ida.addresses["sub_handler"] = "0x7000"
        ida.addresses["router"] = "0x7100"
        ida.xrefs["0x7000"] = [
            {"type": "code", "address": "0x7104",
             "function": {"name": "router", "address": "0x7100"}}]
        ida.xrefs["0x7100"] = []
        ida.code["0x7100"] = (
            'if (strcmp(path, "/goform/SetX") == 0) { sub_handler(wp); }')
        position = entry_chain.role(ida, "sub_handler", "0x7000")
        self.assertEqual(position["role"], "handler_callee")
        self.assertEqual(position["strategy"], "strcmp-chain")
        self.assertEqual(position["confidence"], "low")

    def test_available_requires_route_strings(self):
        self.assertTrue(entry_chain.available(FakeIDA()))

        class NoStrings(FakeIDA):
            def execute(self, tool, args):
                if tool == "strings":
                    raise RuntimeError("unsupported")
                return super().execute(tool, args)

        self.assertFalse(entry_chain.available(NoStrings()))


if __name__ == "__main__":
    unittest.main()
