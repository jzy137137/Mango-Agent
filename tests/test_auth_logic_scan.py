import tempfile
import unittest
from pathlib import Path

from mango.tools.auth_logic_scan import (
    read_function_inventory,
    scan_ghidra,
    scan_ida,
)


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


class FakeGhidra:
    def __init__(self, records=None):
        self.records = records
        self.addresses = None

    def decompile(self, addresses):
        self.addresses = list(addresses)
        if self.records is not None:
            return self.records
        return {
            "1000": {"status": "ok",
                     "code": "hmac_verify(); v25 = strlen(v28); "
                             "if ( strncmp(v29, v28, v25) ) return 0;"},
            "2000": {"status": "ok", "code": "strcpy(dst, src); return 0;"},
            "4432bc": {"status": "error", "error": "no function containing 4432bc"},
        }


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

    def test_bulk_ghidra_scan_counts_thunks_and_finds_hit(self):
        functions = [
            {"address": "0x1000", "name": "sub_1000", "size": "0x80"},
            {"address": "0x2000", "name": "sub_2000", "size": "0x40"},
            {"address": "0x4432bc", "name": "import_thunk", "size": "0x4"},
        ]
        ghidra = FakeGhidra()
        result = scan_ghidra(ghidra, functions)
        self.assertEqual(ghidra.addresses, ["0x1000", "0x2000", "0x4432bc"])
        self.assertEqual(result["backend"], "ghidra-bulk")
        self.assertEqual(result["functions_seen"], 3)
        self.assertEqual(result["functions_scanned"], 2)
        self.assertEqual(result["functions_decompiled"], 2)
        self.assertEqual(result["skipped_no_function"], 1)
        self.assertEqual(result["decompile_errors"], 0)
        self.assertTrue(result["coverage_ok"])
        self.assertEqual(len(result["hits"]), 1)
        self.assertEqual(result["hits"][0]["function"], "sub_1000")

    def test_bulk_ghidra_scan_respects_max_functions(self):
        functions = [
            {"address": "0x1000", "name": "sub_1000", "size": "0x80"},
            {"address": "0x2000", "name": "sub_2000", "size": "0x40"},
        ]
        ghidra = FakeGhidra()
        result = scan_ghidra(ghidra, functions, max_functions=1)
        self.assertEqual(ghidra.addresses, ["0x1000"])
        self.assertEqual(result["functions_scanned"], 1)

    def test_bulk_ghidra_scan_all_failures_is_uncovered(self):
        functions = [{"address": "0x1000", "name": "sub_1000", "size": "0x80"}]
        ghidra = FakeGhidra({"1000": {"status": "error", "error": "Ghidra failed"}})
        result = scan_ghidra(ghidra, functions)
        self.assertEqual(result["functions_scanned"], 0)
        self.assertEqual(result["decompile_errors"], 1)
        self.assertFalse(result["coverage_ok"])
        self.assertIn("zero hits is NOT evidence", result["coverage_warning"])

    def test_function_inventory_reader(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "functions.txt"
            path.write_text("count 2\n0x402d40 entry 0x58\n"
                            "0x405eec http_parser_main 0x17f4\n", encoding="utf-8")
            functions = read_function_inventory(path)
        self.assertEqual(functions, [
            {"address": "0x402d40", "name": "entry", "size": "0x58"},
            {"address": "0x405eec", "name": "http_parser_main", "size": "0x17f4"},
        ])


if __name__ == "__main__":
    unittest.main()
