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


if __name__ == "__main__":
    unittest.main()
