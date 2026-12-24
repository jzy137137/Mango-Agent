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

    def test_param_names_skip_ghidra_warning_comment(self):
        code = ("/* WARNING: Removing unreachable block (ram,0x0047f410) */\n"
                "void set_qosMib_list(undefined1 *param_1,char param_2)")
        self.assertEqual(ctree_taint._param_names(code), ['param_1', 'param_2'])

    def test_ctree_chain(self):
        rows = ctree_taint.analyze(FakeIDA(), "0x1000")
        self.assertTrue(rows)
        self.assertEqual(rows[0]["source"]["api"], "sub_2BA8C")
        self.assertEqual(rows[0]["sink"]["api"], "doSystemCmd")
        self.assertEqual(rows[0]["sink"]["via"], "v2")


class WrapperIDA:
    """The candidate calls sub_WRAP(v2); sub_WRAP has a command sink of its own."""

    def __init__(self, wrapper_code):
        self.wrapper_code = wrapper_code

    def execute(self, tool, args):
        if tool == "decompiler_info":
            return {"lvars": [{"name": "v2", "type": "char *"}],
                    "lines": [{"line": 0, "text": "v2 = sub_2BA8C(...)"},
                              {"line": 1, "text": "sub_WRAP(v2)"}]}
        if tool == "def_use":
            if args.get("address") == "0x2000":
                return {"events": [{"event": "call", "address": "0x3",
                                    "callee": "\x08doSystemCmd\x02",
                                    "args": [{"lvar": "a1"}]}]}
            return {"events": [
                {"event": "assign", "address": "0x1", "lvar": "v2"},
                {"event": "call", "address": "0x2", "callee": "\x08sub_WRAP\x02",
                 "args": [{"lvar": "v2"}]}]}
        if tool == "function_by_name":
            return {"address": "0x2000"}
        if tool == "decompile":
            return {"code": "/* line: 0, address: 0x2000 */ int __fastcall sub_WRAP(int a1, int a2)\n{\n"
                            + self.wrapper_code + "\n}\n"}
        raise AssertionError(tool)


class TestInducedSink(unittest.TestCase):
    def test_parameter_not_reaching_inner_sink_is_marked_false(self):
        rows = ctree_taint.analyze(WrapperIDA("  doSystemCmd(\"echo x\");"), "0x1000")
        self.assertTrue(rows)
        self.assertEqual(rows[0]["sink"]["wrapper"], "sub_WRAP")
        self.assertIs(rows[0]["sink_verified"], False)

    def test_parameter_reaching_inner_sink_is_marked_true(self):
        rows = ctree_taint.analyze(WrapperIDA("  doSystemCmd(\"echo %s\", a1);"), "0x1000")
        self.assertTrue(rows)
        self.assertIs(rows[0]["sink_verified"], True)


if __name__ == "__main__":
    unittest.main()
