"""Synthetic tests for hidden endpoint discovery and handler confirmation."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from mango.dynamic import endpoint_discovery as ed
from mango.dynamic import dynamic_bof_offset
from mango.dynamic import dynamic_reachability
from mango.dynamic import dynamic_runner


class TestEndpointDiscovery(unittest.TestCase):
    def test_candidate_paths_ranks_pool_and_name_variants(self):
        pool = ["/goform/getcfm", "/goform/setcfm",
                {"endpoint": "/goform/GetParentControlInfo"},
                {"endpoint": "/unrelated/thing"}]
        paths = ed.candidate_paths("formSetCfm", pool, limit=8)
        self.assertIn("/goform/setcfm", paths)
        self.assertIn("/goform/SetCfm", paths)
        self.assertIn("/goform/formSetCfm", paths)
        self.assertNotIn("/unrelated/thing", paths)
        self.assertEqual(len(paths), len(set(paths)))
        self.assertTrue(ed.candidate_paths("formSetCfm", pool, limit=0) == [])

    def test_discover_confirms_handler_hit_then_applies_endpoint(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            report = {
                "function": "formTest", "address": "0x44a0c", "endpoints": [],
                "dynamic_queue": [{
                    "function": "formTest", "address": "0x44a0c", "chain_index": 0,
                    "source": "sub_2BA8C", "source_param": "x", "sink": "strcpy",
                    "sink_category": "bof"}],
                "flow": {"chains": [{
                    "source": {"api": "sub_2BA8C", "kind": "external_input_candidate",
                               "source_param": "x"},
                    "sink": {"api": "strcpy", "sink_category": "bof", "arguments": []},
                    "guard": ""}]},
            }
            (folder / "report.json").write_text(json.dumps(report), encoding="utf-8")
            seen = []

            def fake_probe(request, runtime, **kwargs):
                seen.append(request)
                hit = request["path"] == "/goform/setcfm"
                return {"ok": True, "service_ready": True, "sent": True,
                        "hits": {"handler": 1 if hit else 0, "source": 2},
                        "reached": {"handler": hit, "source": True}, "error": ""}

            with mock.patch.object(dynamic_bof_offset, "prepare_runtime",
                                   return_value=({"root": "/tmp", "guest_qemu": "qemu",
                                                  "guest_bin": "/httpd"}, "")), \
                    mock.patch.object(dynamic_bof_offset, "find_gdb",
                                      return_value="/usr/bin/gdb-multiarch"), \
                    mock.patch.object(dynamic_runner, "find_runtime",
                                      return_value={"args": []}), \
                    mock.patch.object(dynamic_reachability, "probe_request",
                                      side_effect=fake_probe):
                doc = ed.discover_for_folder(
                    folder, ["/goform/SetCfm", "/goform/setcfm",
                             "/goform/should_not_probe"], binary="dummy",
                    rootfs="dummy", arch="armel", host="192.168.0.1", port=80,
                    bootstrap_path="/main.html", write=True, apply=True,
                    stop_on_first=True)
            self.assertEqual(doc["confirmed"], ["/goform/setcfm"])
            self.assertEqual(len(seen), 2)
            self.assertTrue(seen[0]["path"] == "/goform/SetCfm")
            report_after = json.loads((folder / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(report_after["endpoints"][0]["endpoint"], "/goform/setcfm")
            self.assertEqual(report_after["endpoints"][0]["mapping_status"], "found")
            self.assertTrue(report_after["endpoint_discovery"]["confirmed"])
            self.assertTrue((folder / "endpoint-discovery.json").is_file())

    def test_no_handler_hit_does_not_apply_endpoint(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            report = {
                "function": "formTest", "address": "0x44a0c", "endpoints": [],
                "dynamic_queue": [{"chain_index": 0, "address": "0x44a0c",
                                   "source": "sub_2BA8C", "source_param": "x"}],
                "flow": {"chains": [{"source": {"api": "sub_2BA8C",
                                                 "kind": "external_input_candidate"},
                                      "sink": {"api": "strcpy", "sink_category": "bof"}}]},
            }
            (folder / "report.json").write_text(json.dumps(report), encoding="utf-8")
            fake = {"ok": True, "service_ready": True, "sent": True,
                    "hits": {"handler": 0, "source": 1},
                    "reached": {"handler": False, "source": True}, "error": ""}
            with mock.patch.object(dynamic_bof_offset, "prepare_runtime",
                                   return_value=({"root": "/tmp", "guest_qemu": "qemu",
                                                  "guest_bin": "/httpd"}, "")), \
                    mock.patch.object(dynamic_bof_offset, "find_gdb",
                                      return_value="/usr/bin/gdb-multiarch"), \
                    mock.patch.object(dynamic_runner, "find_runtime",
                                      return_value={"args": []}), \
                    mock.patch.object(dynamic_reachability, "probe_request",
                                      return_value=fake):
                doc = ed.discover_for_folder(
                    folder, ["/goform/FormTest"], binary="dummy", rootfs="dummy",
                    arch="armel", host="192.168.0.1", port=80,
                    bootstrap_path="/main.html", apply=True)
            self.assertEqual(doc["confirmed"], [])
            report_after = json.loads((folder / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(report_after["endpoints"], [])


if __name__ == "__main__":
    unittest.main()
