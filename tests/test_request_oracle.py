import unittest

from mango.dynamic.request_oracle import (
    classify_attempt, schema_hints, typed_variants,
)


class TestRequestOracle(unittest.TestCase):
    def test_invalid_input_precedes_handler_reached(self):
        a = {"http_status": 200,
             "resp": "_ErrorInvalidInput: Invalid string member value"}
        r = classify_attempt(a, {"handler_reached": True, "source_reached": True,
                                 "sink_wrapper_reached": False})
        self.assertEqual(r["verdict"], "invalid_input")
        self.assertFalse(r["valid_for_no_crash"])

    def test_not_reached_and_handler_only(self):
        r = classify_attempt({"http_status": 404, "resp": "no"},
                             {"handler_reached": False})
        self.assertEqual(r["verdict"], "not_reached")
        r2 = classify_attempt({"http_status": 200, "resp": "ok"},
                              {"handler_reached": True,
                               "sink_wrapper_reached": False})
        self.assertEqual(r2["verdict"], "reached_handler_no_sink")
        self.assertFalse(r2["valid_for_no_crash"])

    def test_reached_sink_no_crash_is_usable_negative(self):
        r = classify_attempt({"http_status": 200, "resp": "ok"},
                             {"handler_reached": True, "source_reached": True,
                              "sink_wrapper_reached": True})
        self.assertEqual(r["verdict"], "reached_sink_no_crash")
        self.assertTrue(r["valid_for_no_crash"])

    def test_crash_requires_sink_evidence(self):
        a = {"signal": "SIGSEGV"}
        self.assertEqual(classify_attempt(
            a, {"handler_reached": True, "sink_wrapper_reached": True})["verdict"],
            "confirmed_crash")
        self.assertEqual(classify_attempt(
            a, {"handler_reached": True, "sink_wrapper_reached": False})["verdict"],
            "crash_without_sink")
        self.assertEqual(classify_attempt(a, {})["verdict"], "crash_unverified")

    def test_reach_summary_wrapper(self):
        r = classify_attempt({"http_status": 200}, {"summary": {
            "handler_reached": True, "sink_wrapper_reached": True}})
        self.assertEqual(r["verdict"], "reached_sink_no_crash")

    def test_function_level_hit_does_not_promote_to_sink(self):
        r = classify_attempt({"http_status": 200, "resp": "ok"}, {
            "handler_reached": True, "source_reached": None,
            "sink_wrapper_reached": None,
            "source_sink_function_reached": True})
        self.assertEqual(r["verdict"], "reached_handler_no_sink")
        self.assertFalse(r["valid_for_no_crash"])
        self.assertTrue(r["source_sink_function_reached"])

    def test_schema_hints_for_invalid_string_member(self):
        h = schema_hints("_ErrorInvalidInput: Invalid string member value")
        self.assertEqual(h["kind"], "type_mismatch")
        self.assertEqual(h["observed_type"], "string")
        self.assertIn("integer", h["suggested_types"])

    def test_typed_variants_cover_integer_bool_null(self):
        vals = typed_variants("abc")
        types = {x["type"] for x in vals}
        self.assertTrue({"integer", "boolean", "null", "array", "object"} <= types)
        self.assertIn({"type": "integer", "value": 0}, vals)
        self.assertIn({"type": "null", "value": None}, vals)


if __name__ == "__main__":
    unittest.main()
