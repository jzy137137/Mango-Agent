"""Statement-level taint engine checks. Synthetic decompiler output only."""
import unittest

import statement_taint


GETTER_CODE = (
    "/* line: 0, address: 0x3000 */ char *__fastcall sub_2BA8C(int a1, char *a2)\n"
    "/* line: 1 */ {\n"
    "/* line: 2 */   return sub_1FBF4(*(_DWORD *)(a1 + 32), (const char *)a2);\n"
    "/* line: 3 */ }\n"
)


class FakeIDA:
    """Canned decompiler_info / def_use / decompile answers per address."""

    def __init__(self, lines, wrappers=None, events=None):
        self.lines = lines
        self.wrappers = {"0x3000": {"name": "sub_2BA8C", "code": GETTER_CODE,
                                    "events": {"events": []}}}
        self.wrappers.update(wrappers or {})
        self.events = events if events is not None else {"events": []}

    def execute(self, tool, args):
        if tool == "decompiler_info":
            return {"lvars": [], "lines": [{"line": i, "text": text}
                                           for i, text in enumerate(self.lines)]}
        if tool == "def_use":
            if args.get("address") in self.wrappers:
                return self.wrappers[args["address"]].get("events", {"events": []})
            return self.events
        if tool == "function_by_name":
            name = args.get("name")
            for address, wrapper in self.wrappers.items():
                if wrapper.get("name") == name:
                    return {"address": address}
            return {}
        if tool == "decompile":
            for address, wrapper in self.wrappers.items():
                if address == args.get("address"):
                    return wrapper.get("code", "")
            return ""
        raise AssertionError(tool)


class TestStatementTaint(unittest.TestCase):
    def test_assignment_propagates_source_to_sink(self):
        ida = FakeIDA([
            "  char buf[64];",
            "  char *src;",
            '  src = sub_2BA8C(a1, "name", "x");',
            "  strcpy(buf, src);",
        ])
        rows = statement_taint.analyze(ida, "0x1000")
        self.assertEqual(len(rows), 1)
        chain = rows[0]
        self.assertEqual(chain["source"]["api"], "sub_2BA8C")
        self.assertEqual(chain["source"]["source_param"], "name")
        self.assertEqual(chain["sink"]["api"], "strcpy")
        self.assertEqual(chain["sink"]["via"], "src")
        self.assertEqual(chain["sink"]["argument_index"], 1)
        self.assertEqual(chain["memory_write"]["destination"]["capacity_bytes"], 64)

    def test_constant_overwrite_kills_taint(self):
        ida = FakeIDA([
            "  char buf[64];",
            '  src = sub_2BA8C(a1, "name", "x");',
            "  src = 0;",
            "  strcpy(buf, src);",
        ])
        self.assertEqual(statement_taint.analyze(ida, "0x1000"), [])

    def test_conditional_overwrite_does_not_kill(self):
        ida = FakeIDA([
            "  char buf[64];",
            '  src = sub_2BA8C(a1, "name", "x");',
            "  if (!src) {",
            "    src = 0;",
            "  }",
            "  strcpy(buf, src);",
        ])
        self.assertEqual(len(statement_taint.analyze(ida, "0x1000")), 1)

    def test_bounded_upstream_copy_is_recorded(self):
        ida = FakeIDA([
            "  char buf[64];",
            "  char tmp[64];",
            '  src = sub_2BA8C(a1, "name", "x");',
            "  strncpy(tmp, src, 0x10);",
            "  strcpy(buf, tmp);",
        ])
        rows = statement_taint.analyze(ida, "0x1000")
        self.assertTrue(rows)
        chain = next(item for item in rows if item["sink"]["api"] == "strcpy")
        self.assertEqual(chain["bounded_source"], 16)

    def test_wrapper_argument_is_remapped_to_inner_position(self):
        wrapper_code = (
            "/* line: 0, address: 0x2000 */ int __fastcall sub_WRAP(char *a1)\n"
            "/* line: 1 */ {\n"
            "/* line: 2 */   doSystemCmd(\"echo %s\", a1);\n"
            "/* line: 3 */ }\n"
        )
        wrapper_events = {"events": [
            {"event": "call", "callee": "\x08doSystemCmd\x02", "args": [{"lvar": "a1"}]}]}
        ida = FakeIDA([
            '  src = sub_2BA8C(a1, "name", "x");',
            "  sub_WRAP(src);",
        ], wrappers={"0x2000": {"name": "sub_WRAP", "code": wrapper_code,
                                "events": wrapper_events}})
        rows = statement_taint.analyze(ida, "0x1000")
        self.assertEqual(len(rows), 1)
        chain = rows[0]
        self.assertEqual(chain["sink"]["api"], "doSystemCmd")
        self.assertEqual(chain["sink"]["wrapper"], "sub_WRAP")
        self.assertEqual(chain["sink"]["arguments"], ['"echo %s"', "a1"])
        self.assertEqual(chain["sink"]["argument_index"], 1)
        self.assertIs(chain["sink_verified"], True)

    def test_wrapper_not_forwarding_argument_is_marked_unverified(self):
        wrapper_code = (
            "/* line: 0, address: 0x2000 */ int __fastcall sub_WRAP(char *a1)\n"
            "/* line: 1 */ {\n"
            "/* line: 2 */   doSystemCmd(\"echo fixed\");\n"
            "/* line: 3 */ }\n"
        )
        wrapper_events = {"events": [
            {"event": "call", "callee": "\x08doSystemCmd\x02", "args": []}]}
        ida = FakeIDA([
            '  src = sub_2BA8C(a1, "name", "x");',
            "  sub_WRAP(src);",
        ], wrappers={"0x2000": {"name": "sub_WRAP", "code": wrapper_code,
                                "events": wrapper_events}})
        rows = statement_taint.analyze(ida, "0x1000")
        self.assertEqual(len(rows), 1)
        self.assertIs(rows[0]["sink_verified"], False)


if __name__ == "__main__":
    unittest.main()
