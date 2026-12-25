import unittest

from mango.tools.auth_logic_scan import scan_ida


class FakeIDA:
    def __init__(self):
        self.calls = 0

    def execute(self, tool, args):
        if tool == "functions":
            if args["offset"] == 0:
                return {"data": [{"address": "0x1000", "name": "sub_1000", "size": "0x80"},
                                 {"address": "0x2000", "name": "sub_2000", "size": "0x40"}],
                        "next_offset": 2}
            return {"data": [], "next_offset": None}
        if tool == "decompile":
            self.calls += 1
            if args["address"] == "0x1000":
                return {"code": "hmac_verify(); v25 = strlen(v28); "
                                "if ( strncmp(v29, v28, v25) ) return 0;"}
            return {"code": "strcpy(dst, src); return 0;"}
        raise AssertionError(tool)


class TestAuthLogicScan(unittest.TestCase):
    def test_scan_finds_hmac_prefix_candidate_without_a_target_address(self):
        result = scan_ida(FakeIDA())
        self.assertEqual(result["functions_scanned"], 2)
        self.assertEqual(len(result["hits"]), 1)
        hit = result["hits"][0]
        self.assertEqual(hit["function"], "sub_1000")
        self.assertEqual(hit["rule"], "attacker_controlled_hmac_prefix_compare")
        self.assertEqual(hit["length_operand"], "v28")

    def test_scan_stops_at_max_functions(self):
        result = scan_ida(FakeIDA(), max_functions=1)
        self.assertEqual(result["functions_scanned"], 1)

    def test_scan_without_hmac_text_has_no_hit(self):
        class NoHMAC(FakeIDA):
            def execute(self, tool, args):
                if tool == "decompile":
                    return {"code": "v25 = strlen(v28); strncmp(v29, v28, v25);"}
                return super().execute(tool, args)
        self.assertEqual(scan_ida(NoHMAC())["hits"], [])

    def test_all_decompile_errors_reports_uncovered(self):
        class Broken(FakeIDA):
            def execute(self, tool, args):
                if tool == "decompile":
                    raise RuntimeError("Hex-Rays decompiler is not available")
                return super().execute(tool, args)
        result = scan_ida(Broken())
        self.assertEqual(result["functions_scanned"], 2)
        self.assertEqual(result["functions_decompiled"], 0)
        self.assertEqual(result["decompile_errors"], 2)
        self.assertFalse(result["coverage_ok"])
        self.assertIn("zero hits is NOT evidence", result["coverage_warning"])


if __name__ == "__main__":
    unittest.main()
