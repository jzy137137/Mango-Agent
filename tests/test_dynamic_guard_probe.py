"""Synthetic test for the guard-field completion probe."""
import json
import tempfile
import unittest
import urllib.parse
from pathlib import Path
from unittest import mock

from mango.dynamic import dynamic_guard_probe
from mango.dynamic import dynamic_runner

GUARD = (
    'v13 = sub_2BA8C((int)a1, (int)"funcpara2", (int)byte_DFA30);\x00'
    'v15 = sub_2BA8C((int)a1, (int)"funcname", (int)byte_DFA30);\x00'
    'if ( !strcmp(v15, "save_list_data") )\x00{\x00'
    'v14 = sub_2BA8C((int)a1, (int)"funcpara1", (int)byte_DFA30);\x00'
    'v13 = sub_2BA8C((int)a1, (int)"funcpara2", (int)byte_DFA30);\x00}\x00'
    'else if ( !strcmp(v15, "changelanip") )\x00{\x00}\x00'
)


class TestGuardProbe(unittest.TestCase):
    def _write(self, folder):
        report = {"function": "formTest", "flow": {"chains": [{"guard": GUARD}]}}
        request = {"channel": "form", "method": "POST",
                   "path": "/goform/formTest", "param": "funcpara1",
                   "value": "A" * 64, "body": "funcpara1=" + "A" * 64,
                   "headers": {"Content-Type": "application/x-www-form-urlencoded"},
                   "host": "127.0.0.1", "port": 80}
        dynamic = {
            "measurements": {"binary": "httpd", "rootfs": str(folder),
                             "arch": "armel", "host": "127.0.0.1", "port": 80,
                             "bootstrap_path": "/main.html", "timeout": 0.1},
            "control": {"status": "no-crash"}, "env_broken": False,
            "results": [{"function": "formTest", "chain_index": 0,
                         "verdict": "dynamic_no_crash", "source_param": "funcpara1",
                         "sink_category": "bof", "rows": [{"req": request}]}],
        }
        (folder / "report.json").write_text(json.dumps(report), encoding="utf-8")
        (folder / "dynamic.json").write_text(json.dumps(dynamic), encoding="utf-8")

    def test_positive_field_candidate_stops_the_probe(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            self._write(folder)
            seen = []

            def fake_request(request, runtime, **kwargs):
                fields = urllib.parse.parse_qs(request.get("body") or "")
                seen.append((len(request.get("value") or ""),
                             fields.get("funcname", [""])[0]))
                hit = (fields.get("funcname", [""])[0] == "save_list_data"
                       and len(request.get("value") or "") >= 200)
                return {"status": "crash" if hit else "no-crash",
                        "signal": "SIGSEGV" if hit else "", "exit": -11 if hit else 0,
                        "resp_len": 0 if hit else 2}

            with mock.patch.object(dynamic_runner, "find_runtime",
                                   return_value={"label": "fake"}), \
                    mock.patch.object(dynamic_runner, "run_isolated_request",
                                      side_effect=fake_request):
                document = dynamic_guard_probe.run_for_folder(
                    folder, write=True, log=lambda *a: None)
            chain = document["chains"][0]
            self.assertTrue(chain["positive"])
            self.assertEqual(chain["probe_verdict"], "dynamic_crash")
            self.assertEqual(chain["attempts"][-1]["payload_len"], 200)
            self.assertEqual(seen[-1], (200, "save_list_data"))
            self.assertTrue((folder / "guard-probe.json").is_file())
            # source-only requests are the baseline and must not be repeated as a side effect
            self.assertEqual(len(seen), 3)
            self.assertEqual([item[0] for item in seen], [64, 64, 200])

    def test_positive_original_verdict_is_not_probed(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            self._write(folder)
            dynamic = json.loads((folder / "dynamic.json").read_text(encoding="utf-8"))
            dynamic["results"][0]["verdict"] = "dynamic_crash"
            (folder / "dynamic.json").write_text(json.dumps(dynamic), encoding="utf-8")
            with mock.patch.object(dynamic_runner, "find_runtime",
                                   return_value={"label": "fake"}), \
                    mock.patch.object(dynamic_runner, "run_isolated_request") as run:
                document = dynamic_guard_probe.run_for_folder(
                    folder, write=False, log=lambda *a: None)
            run.assert_not_called()
            self.assertEqual(document["chains"], [])


if __name__ == "__main__":
    unittest.main()
