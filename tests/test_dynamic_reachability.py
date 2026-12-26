import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from mango.dynamic import dynamic_reachability as reach


def probe(ok=True, hits=None):
    breakpoints = {"handler": "0x1000", "source": "0x2000", "sink_wrapper": "0x3000"}
    hits = hits or {}
    return {
        "ok": ok, "sent": ok, "breakpoints": breakpoints,
        "reached": {role: (bool(hits.get(role)) if ok else None)
                    for role in breakpoints},
        "hits": {role: int(hits.get(role) or 0) for role in breakpoints},
    }


class TestDynamicReachability(unittest.TestCase):
    def test_parse_address_and_breakpoints(self):
        self.assertEqual(reach.parse_address("0xb04d4"), 0xB04D4)
        self.assertEqual(reach.parse_address("sub_B00FC"), 0xB00FC)
        self.assertIsNone(reach.parse_address("doSystemCmd"))
        report = {"function": "f", "address": "0xb04d4",
                  "flow": {"chains": [{"sink": {"wrapper": "sub_B00FC",
                                                "api": "doSystemCmd"}}]}}
        result = {"chain_index": 0, "address": "0xb04d4", "source": "sub_2BA8C"}
        self.assertEqual(reach.breakpoints_for(report, result), {
            "handler": 0xB04D4, "source": 0x2BA8C, "sink_wrapper": 0xB00FC,
        })

    def test_gdb_script_sets_each_breakpoint(self):
        script = reach.gdb_script({"handler": 0xB04D4, "sink_wrapper": 0xB00FC},
                                  "armel", 34567)
        self.assertIn("set architecture arm", script)
        self.assertIn("set endian little", script)
        self.assertIn("target remote :34567", script)
        self.assertIn("break *0xb04d4", script)
        self.assertIn("break *0xb00fc", script)
        self.assertIn("MANGO_REACH_HIT handler", script)
        self.assertIn("MANGO_REACH_HIT sink_wrapper", script)
        self.assertEqual(script.count("continue"), 3)

    def test_function_level_fallback_when_exact_addresses_missing(self):
        report = {"function": "formSetPPTPServer", "address": "0x478690",
                  "flow": {"chains": [{
                      "source": {"api": "websGetVar",
                                 "location": {"function_address": "0x478164"}},
                      "sink": {"api": "sprintf",
                               "function_address": "0x478164"}}]}}
        result = {"chain_index": 0, "address": "0x478690",
                  "source": "websGetVar"}
        points = reach.breakpoints_for(report, result)
        self.assertEqual(points, {"handler": 0x478690,
                                  "source_sink_function": 0x478164})
        rows = [{"probe": {
            "ok": True,
            "breakpoints": {"handler": "0x478690",
                            "source_sink_function": "0x478164"},
            "reached": {"handler": True, "source_sink_function": True}}}]
        summary = reach._chain_summary(rows)
        self.assertTrue(summary["source_sink_function_reached"])
        self.assertIsNone(summary["source_reached"])
        self.assertIsNone(summary["sink_wrapper_reached"])

    def test_hit_counting_ignores_unknown_roles(self):
        text = ("MANGO_REACH_HIT handler\nblah\nMANGO_REACH_HIT handler\n"
                "MANGO_REACH_HIT sink_wrapper\nMANGO_REACH_HIT other\n")
        self.assertEqual(reach.count_hits(text), {
            "handler": 2, "source": 0, "sink_wrapper": 1})

    def test_chain_summary_distinguishes_unchecked_roles(self):
        rows = [{"probe": {"ok": True, "breakpoints": {"handler": "0x1000"},
                           "reached": {"handler": True}}}]
        summary = reach._chain_summary(rows)
        self.assertTrue(summary["handler_reached"])
        self.assertIsNone(summary["sink_wrapper_reached"])
        self.assertIsNone(summary["source_reached"])
        self.assertEqual(summary["status"], "reached_handler")

    def test_run_for_folder_writes_reachability_and_attaches_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            binary = folder / "httpd"
            binary.write_bytes(b"test-binary")
            dyn = {
                "schema": "mango-dynamic/1",
                "measurements": {"binary": str(binary), "rootfs": tmp,
                                 "arch": "armel", "host": "127.0.0.1",
                                 "port": 80, "bootstrap_path": "/main.html",
                                 "timeout": 4.0},
                "results": [
                    {"chain_index": 0, "function": "f", "address": "0x1000",
                     "source": "sub_2000", "verdict": "dynamic_no_crash",
                     "rows": [
                         {"req": {"param": "p", "value": "A", "method": "POST",
                                  "path": "/x"},
                          "result": {"status": "no-crash"}},
                         {"req": {"param": "p", "value": "AAAA", "method": "POST",
                                  "path": "/x"},
                          "result": {"status": "no-crash"}},
                     ]},
                    {"chain_index": 1, "function": "g", "address": "0x4000",
                     "source": "sub_5000", "verdict": "dynamic_crash",
                     "rows": [{"req": {"param": "q", "value": "B"},
                               "result": {"status": "crash"}}]},
                ],
            }
            report = {"schema": "firmware-study/1",
                      "flow": {"chains": [
                          {"sink": {"wrapper": "sub_3000"}},
                          {"sink": {"wrapper": "sub_6000"}},
                      ]}}
            (folder / "dynamic.json").write_text(
                json.dumps(dyn, ensure_ascii=False), encoding="utf-8")
            (folder / "report.json").write_text(
                json.dumps(report, ensure_ascii=False), encoding="utf-8")
            calls = []

            def fake_probe(request, runtime, **kwargs):
                calls.append((request, kwargs))
                return probe(True, {"handler": 1 if len(request["value"]) > 1 else 0})

            with patch.object(reach.offset_probe, "prepare_runtime",
                              return_value=({"root": tmp}, "")), \
                    patch.object(reach.offset_probe, "find_gdb",
                                 return_value="/usr/bin/gdb"), \
                    patch.object(reach.dynamic_runner, "find_runtime",
                                 return_value={"args": []}), \
                    patch.object(reach, "probe_request", side_effect=fake_probe):
                result = reach.run_for_folder(folder, log=lambda *_: None)
            self.assertEqual(len(calls), 2)
            self.assertEqual([call[0]["value"] for call in calls], ["A", "AAAA"])
            self.assertEqual(result["counts"]["chains_checked"], 1)
            self.assertEqual(result["counts"]["handler_reached_chains"], 1)
            self.assertEqual(result["counts"]["sink_wrapper_reached_chains"], 0)
            self.assertTrue((folder / "reachability.json").is_file())
            self.assertTrue((folder / "reachability.md").is_file())
            attached = json.loads((folder / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(attached["reachability"]["schema"], reach.SCHEMA)
            self.assertEqual(len(attached["reachability"]["chains"]), 1)
            self.assertNotIn("results", attached["reachability"])


if __name__ == "__main__":
    unittest.main()
