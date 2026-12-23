"""Statement-level taint engine checks. Synthetic decompiler output only."""
import unittest

from mango.rules import keep_rules
from mango.analysis import statement_taint


GETTER_CODE = (
    "/* line: 0, address: 0x3000 */ char *__fastcall sub_2BA8C(int a1, char *a2)\n"
    "/* line: 1 */ {\n"
    "/* line: 2 */   return sub_1FBF4(*(_DWORD *)(a1 + 32), (const char *)a2);\n"
    "/* line: 3 */ }\n"
)


class FakeIDA:
    """Canned decompiler_info / def_use / decompile answers per address."""

    def __init__(self, lines, wrappers=None, events=None, helper_lines=None):
        self.lines = lines
        self.wrappers = {"0x3000": {"name": "sub_2BA8C", "code": GETTER_CODE,
                                    "events": {"events": []}}}
        self.wrappers.update(wrappers or {})
        self.events = events if events is not None else {"events": []}
        self.helper_lines = helper_lines or {}

    def execute(self, tool, args):
        if tool == "decompiler_info":
            address = args.get("address")
            texts = self.helper_lines.get(address, self.lines)
            return {"lvars": [], "lines": [{"line": i, "text": text}
                                           for i, text in enumerate(texts)]}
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

    def test_call_return_assignment_kills_previous_taint(self):
        ida = FakeIDA([
            "  char buf[64];",
            '  src = sub_2BA8C(a1, "name", "x");',
            '  src = nvram_set("name", src);',
            "  strcpy(buf, src);",
        ])
        rows = statement_taint.analyze(ida, "0x1000")
        self.assertEqual([item for item in rows if item["sink"]["api"] == "strcpy"], [])

    def test_guard_content_filter_marks_chain_for_review(self):
        validator_code = (
            "int __fastcall sub_FILTER(const char *a1)\n"
            "{\n"
            "  if ( strchr(a1, 59) || strchr(a1, 38) ) return 0;\n"
            '  if ( strstr(a1, "<script") ) return 0;\n'
            "  return 1;\n"
            "}\n"
        )
        ida = FakeIDA([
            "  char buf[32];",
            '  src = sub_2BA8C(a1, "name", "x");',
            "  if ( !sub_FILTER(src) )",
            "  {",
            "    return;",
            "  }",
            "  strcpy(buf, src);",
        ], wrappers={"0x5000": {"name": "sub_FILTER", "code": validator_code,
                                "events": {"events": []}}},
            helper_lines={"0x5000": []})
        rows = statement_taint.analyze(ida, "0x1000")
        chain = next(item for item in rows if item["sink"]["api"] == "strcpy")
        self.assertEqual(chain["validated"], "sub_FILTER")
        decision, reason = keep_rules.classify(chain)
        self.assertEqual(decision, "review")
        self.assertEqual(reason, "validated-by-sub_FILTER")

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

    def test_helper_parameter_propagation_reaches_inner_sink(self):
        helper_code = (
            "int __fastcall sub_H(int a1, char *a2)\n"
            "{\n"
            "  char dst[16];\n"
            "  strcpy(dst, a2);\n"
            "}\n"
        )
        ida = FakeIDA([
            "  char buf[64];",
            '  src = sub_2BA8C(a1, "name", "x");',
            "  sub_H(a1, src);",
        ], wrappers={"0x4000": {"name": "sub_H", "code": helper_code,
                                "events": {"events": []}}},
            helper_lines={"0x4000": ["  char dst[16];", "  strcpy(dst, a2);"]})
        rows = statement_taint.analyze(ida, "0x1000")
        self.assertEqual(len(rows), 1)
        chain = rows[0]
        self.assertEqual(chain["sink"]["api"], "strcpy")
        self.assertEqual(chain["sink"]["arguments"], ["dst", "a2"])
        self.assertEqual(chain["sink"]["argument_index"], 1)
        self.assertIs(chain["sink_verified"], True)
        self.assertEqual(chain["sink"]["helper"], "sub_H")
        self.assertEqual(chain["source"]["api"], "sub_2BA8C")
        self.assertEqual(chain["memory_write"]["destination"]["capacity_bytes"], 16)

    def test_sscanf_tainted_input_propagates_to_destinations(self):
        ida = FakeIDA([
            "  char buf[8];",
            "  char tmp[8];",
            '  src = sub_2BA8C(a1, "list", "x");',
            '  sscanf(src, "%s", tmp);',
            "  strcpy(buf, tmp);",
        ])
        rows = statement_taint.analyze(ida, "0x1000")
        chain = next(item for item in rows if item["sink"]["api"] == "strcpy")
        self.assertEqual(chain["sink"]["arguments"], ["buf", "tmp"])
        self.assertEqual(chain["sink"]["argument_index"], 1)
        self.assertEqual(chain["source"]["api"], "sub_2BA8C")

    def test_sscanf_with_clean_input_kills_previous_destination_taint(self):
        ida = FakeIDA([
            "  char buf[8];",
            '  tmp = sub_2BA8C(a1, "name", "x");',
            '  sscanf(other, "%s", tmp);',
            "  strcpy(buf, tmp);",
        ])
        rows = statement_taint.analyze(ida, "0x1000")
        self.assertEqual([item for item in rows if item["sink"]["api"] == "strcpy"], [])

    def test_two_hop_copy_through_forwarding_helper_is_deep_verified(self):
        outer_code = (
            "int __fastcall sub_WRAP2(int a1, char *a2)\n"
            "{\n"
            "  sub_INNER(a2);\n"
            "}\n"
        )
        inner_code = (
            "int __fastcall sub_INNER(char *a2)\n"
            "{\n"
            "  char dst[16];\n"
            "  strcpy(dst, a2);\n"
            "}\n"
        )
        ida = FakeIDA([
            '  src = sub_2BA8C(a1, "name", "x");',
            "  sub_WRAP2(a1, src);",
        ], wrappers={
            "0x2000": {"name": "sub_WRAP2", "code": outer_code,
                       "events": {"events": [
                           {"event": "call", "callee": "\x08sub_INNER\x02"}]}},
            "0x4000": {"name": "sub_INNER", "code": inner_code,
                       "events": {"events": [
                           {"event": "call", "callee": "\x08strcpy\x02"}]}},
        }, helper_lines={
            "0x2000": ["  sub_INNER(a2);"],
            "0x4000": ["  char dst[16];", "  strcpy(dst, a2);"],
        })
        rows = statement_taint.analyze(ida, "0x1000")
        chain = next(item for item in rows if item["sink"]["api"] == "strcpy")
        self.assertEqual(chain["sink"]["wrapper"], "sub_WRAP2")
        self.assertIs(chain["sink_verified"], True)
        self.assertIs(chain["sink"]["deep_verified"], True)

    def test_getvalue_out_param_statement_is_an_external_config_sink_with_profile(self):
        ida = FakeIDA([
            "  char pwd[32];",
            '  GetValue("adv.ddns1.pwd", (int)pwd);',
        ])
        profile = {
            "out_sinks": {"GetValue": 1},
            "configuration_writable_keys": {"GetValue": ["adv.ddns1.*"]},
        }
        rows = statement_taint.analyze(ida, "0x1000", api_profile=profile)
        chain = next(item for item in rows if item["sink"]["api"] == "GetValue")
        self.assertTrue(chain["sink"]["out_param_sink"])
        self.assertEqual(chain["source"]["api"], "GetValue")
        self.assertEqual(chain["source"]["kind"], "external_input_candidate")
        self.assertEqual(chain["memory_write"]["destination"]["capacity_bytes"], 32)
        self.assertEqual(keep_rules.classify(chain), ("keep", ""))

    def test_getvalue_out_param_statement_stays_config_without_writable_profile(self):
        ida = FakeIDA([
            "  char pwd[32];",
            '  GetValue("adv.ddns1.pwd", (int)pwd);',
        ])
        rows = statement_taint.analyze(ida, "0x1000")
        self.assertEqual(rows, [])

    def test_profile_copy_wrapper_emits_strcpy_schema_for_manual_copy_loop(self):
        ida = FakeIDA([
            "  char dst[72];",
            '  src = sub_2BA8C(a1, "PPPOEPassword", "x");',
            "  sub_4F87C(src, dst);",
        ])
        profile = {"copy_wrappers": {
            "sub_4F87C": {"source_index": 0, "destination_index": 1}}}
        rows = statement_taint.analyze(ida, "0x1000", api_profile=profile)
        chain = next(item for item in rows if item["sink"]["api"] == "strcpy")
        self.assertEqual(chain["sink"]["wrapper"], "sub_4F87C")
        self.assertEqual(chain["sink"]["argument_index"], 1)
        self.assertEqual(chain["sink"]["arguments"], ["dst", "src"])
        self.assertEqual(chain["memory_write"]["destination"]["capacity_bytes"], 72)
        self.assertIs(chain["sink_verified"], True)
        self.assertEqual(keep_rules.classify(chain), ("keep", ""))

    def test_profile_return_sources_adds_vendor_request_getter(self):
        ida = FakeIDA([
            "  char buf[32];",
            '  src = sobj_get_string(a1);',
            "  strcpy(buf, src);",
        ])
        self.assertFalse(any(item["sink"]["api"] == "strcpy"
                             for item in statement_taint.analyze(ida, "0x1000")))
        rows = statement_taint.analyze(
            ida, "0x1000", api_profile={"return_sources": ["sobj_get_string"]})
        chain = next(item for item in rows if item["sink"]["api"] == "strcpy")
        self.assertEqual(chain["source"]["api"], "sobj_get_string")
        self.assertEqual(chain["source"]["kind"], "external_direct")
        self.assertEqual(chain["sink"]["argument_index"], 1)

    def test_profile_return_sources_does_not_leak_to_next_analysis(self):
        ida = FakeIDA([
            "  char buf[32];",
            '  src = sobj_get_string(a1);',
            "  strcpy(buf, src);",
        ])
        statement_taint.analyze(
            ida, "0x1000", api_profile={"return_sources": ["sobj_get_string"]})
        self.assertEqual(statement_taint.analyze(ida, "0x1000"), [])


if __name__ == "__main__":
    unittest.main()
