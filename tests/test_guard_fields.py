"""Synthetic tests for guard-derived form field candidates."""
import unittest

from mango.dynamic import guard_fields as gf

GUARD = (
    'v13 = sub_2BA8C((int)a1, (int)"funcpara2", (int)byte_DFA30);\x00'
    'v15 = sub_2BA8C((int)a1, (int)"funcname", (int)byte_DFA30);\x00'
    'if ( !strcmp(v15, "save_list_data") )\x00'
    '{\x00v14 = sub_2BA8C((int)a1, (int)"funcpara1", (int)byte_DFA30);\x00'
    'v13 = sub_2BA8C((int)a1, (int)"funcpara2", (int)byte_DFA30);\x00'
    'sub_4EC58(v14, v13, 0x7Eu);\x00}\x00'
    'else if ( !strcmp(v15, "changelanip") )\x00{\x00}\x00'
)


class TestGuardFields(unittest.TestCase):
    def test_hints_extract_fields_and_multiple_literals(self):
        hints = gf.guard_field_hints({"guard": GUARD})
        self.assertEqual(hints["fields"], ["funcpara2", "funcname", "funcpara1"])
        self.assertEqual(hints["literals"]["funcname"],
                         ["save_list_data", "changelanip"])

    def test_report_aggregation_and_candidate_generation(self):
        report = {
            "flow": {"chains": [
                {"guard": GUARD},
                {"guard": 'v1 = sub_2BA8C(a1, (int)"msgtype", x);\x00'
                          '!strcmp(v1, "PostMsgToNetctrl")'},
            ]},
        }
        candidates = gf.field_candidates(report, "B" * 200, source_param="funcpara1")
        names = [c.get("funcname") for c in candidates]
        self.assertEqual(names, ["save_list_data", "changelanip"])
        target = next(c for c in candidates if c.get("funcname") == "save_list_data")
        self.assertEqual(target["funcpara1"], "B" * 200)
        self.assertEqual(target["funcpara2"], "AAAAA")
        self.assertEqual(target["msgtype"], "PostMsgToNetctrl")

    def test_no_literal_gets_one_default_candidate(self):
        report = {"flow": {"chains": [
            {"guard": 'v1 = sub_2BA8C(a1, (int)"field1", x);'}]}}
        self.assertEqual(gf.field_candidates(report, "payload", source_param="field1"),
                         [{"field1": "payload"}])

    def test_websgetvar_source_fields_are_added(self):
        report = {"flow": {"chains": [{
            "source": {"api": "websGetVar",
                       "arguments": ["a1", '"startIp"', "(int)byte_4D9E0C"]},
            "guard": ""}, {
            "source": {"api": "websGetVar",
                       "arguments": ["a1", '"endIp"', "(int)byte_4D9E0C"]},
            "guard": ""}]}}
        hints = gf.report_field_hints(report)
        self.assertEqual(hints["fields"], ["startIp", "endIp"])
        cands = gf.field_candidates(report, "B" * 40, source_param="startIp")
        self.assertEqual(cands[0]["startIp"], "B" * 40)
        self.assertEqual(cands[0]["endIp"], "AAAAA")

    def test_websgetvar_truthy_selector_is_completed(self):
        guard = (
            'if ( *(_BYTE *)websGetVar(a1, (int)"done", (int)"") )\x00'
            '{\x00v3 = (char *)websGetVar(a1, (int)"selSSID", (int)"")'
            '\x00}\x00'
        )
        report = {"flow": {"chains": [{
            "source": {"api": "websGetVar",
                       "arguments": ["a1", '"selSSID"', '(int)""']},
            "guard": guard}]}}
        hints = gf.guard_field_hints({"guard": guard})
        self.assertIn("done", hints["fields"])
        cands = gf.field_candidates(report, "A" * 200, source_param="selSSID")
        self.assertTrue(cands[0]["done"])
        self.assertEqual(cands[0]["selSSID"], "A" * 200)

    def test_websgetvar_atoi_selector_literals_are_completed(self):
        guard = (
            'Var = websGetVar(a1, (int)"wanMode", (int)"");\x00'
            'v78 = atoi(Var);\x00'
            'if ( v78 == 2 )\x00{\x00}\x00'
            'if ( v78 == 3 )\x00{\x00}\x00'
            'if ( v78 != 6 )\x00{\x00}\x00'
        )
        report = {"flow": {"chains": [{
            "source": {"api": "websGetVar",
                       "arguments": ["a1", '"pppUserName"', '(int)""']},
            "guard": guard}]}}
        hints = gf.guard_field_hints({"guard": guard})
        self.assertEqual(hints["literals"].get("wanMode"), ["2", "3", "6"])
        cands = gf.field_candidates(report, "x$(touch /tmp/x)",
                                    source_param="pppUserName")
        self.assertEqual([c["wanMode"] for c in cands], ["2", "3", "6"])
        for candidate in cands:
            self.assertEqual(candidate["pppUserName"], "x$(touch /tmp/x)")

    def test_websgetvar_wizard_selector_is_completed(self):
        guard = (
            'if ( *(_BYTE *)websGetVar(a1, (int)"updateLogInPw_page", '
            '(int)"") )\x00'
            '{\x00Var = (const char *)websGetVar(a1, (int)"newpass", '
            '(int)"");\x00}\x00'
        )
        hints = gf.guard_field_hints({"guard": guard})
        self.assertIn("updateLogInPw_page", hints["fields"])

    def test_source_param_is_used_without_arguments(self):
        report = {"flow": {"chains": [{
            "source": {"api": "websGetVar", "source_param": "newpass"},
            "guard": ""}]}}
        hints = gf.report_field_hints(report)
        self.assertEqual(hints["fields"], ["newpass"])
        cands = gf.field_candidates(report, "P", source_param="newpass")
        self.assertEqual(cands[0]["newpass"], "P")

    def test_breakpoint_truthy_selector_is_completed(self):
        report = {
            "flow": {
                "chains": [{
                    "source": {"api": "websGetVar",
                               "source_param": "newpass"},
                    "guard": ""}],
                "breakpoints": [{
                    "location": {
                        "code": 'if ( *(_BYTE *)websGetVar(a1, '
                                '(int)"updateLogInPw_page", (int)"") )'}}],
            },
        }
        hints = gf.report_field_hints(report)
        self.assertIn("updateLogInPw_page", hints["fields"])
        cands = gf.field_candidates(report, "P", source_param="newpass")
        self.assertTrue(cands[0]["updateLogInPw_page"])

    def test_unresolved_atoi_selector_literals_use_source_param(self):
        report = {"flow": {"chains": [{
            "source": {"api": "websGetVar", "source_param": "wanMode"},
            "guard": 'v78 = atoi(Var);\x00if ( v78 == 2 )\x00{}\x00'
                     'if ( v78 == 3 )\x00{}\x00if ( v78 != 6 )\x00{}\x00',
        }, {
            "source": {"api": "websGetVar", "source_param": "pppUserName"},
            "guard": "",
        }]}}
        hints = gf.report_field_hints(report)
        self.assertEqual(hints["literals"].get("wanMode"), ["2", "3", "6"])
        cands = gf.field_candidates(report, "P", source_param="pppUserName",
                                    max_candidates=8)
        self.assertEqual([c["wanMode"] for c in cands], ["2", "3", "6"])
        self.assertTrue(all(c["pppUserName"] == "P" for c in cands))


if __name__ == "__main__":
    unittest.main()
