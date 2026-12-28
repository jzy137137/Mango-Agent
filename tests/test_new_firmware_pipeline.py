import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from mango.dynamic import new_firmware_pipeline as pipeline


class TestLocalPipeline(unittest.TestCase):
    def test_wires_discovery_hints_acceptance_and_outputs(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg = tmp / "config.json"
            cfg.write_text("{}", encoding="utf-8")
            captured = {}

            def fake_disc(rootfs, config_path, log=print):
                captured["discover"] = (rootfs, config_path)
                return {"status": "adapter_proposed",
                        "staged": {"facts": {"notes": []}},
                        "adapter": {"actions": [{"name": "a", "steps": []}]}}

            def fake_repair(rootfs, reports, binary, staged_path, adapter_path,
                            **kw):
                captured["repair"] = kw
                captured["staged"] = json.loads(
                    Path(staged_path).read_text(encoding="utf-8"))
                return {"stage": "dynamic_done",
                        "accepted_adapter": {"actions": []},
                        "record_count": 1, "positive_count": 0}

            acceptance = [{"kind": "http_status", "status": 200}]
            with patch.object(pipeline.runner, "discover_runtime_adapter",
                              fake_disc), \
                    patch.object(pipeline.runner,
                                 "run_new_firmware_with_repair", fake_repair):
                result = pipeline.run_local_pipeline(
                    str(tmp / "rootfs"), str(tmp / "reports"),
                    str(tmp / "rootfs/httpd"), str(cfg),
                    outdir=str(tmp / "out"), acceptance=acceptance,
                    hints=["ensure br0"], max_rounds=3,
                    max_calls=5, max_total_tokens=9000,
                    repair_max_tokens=500, chat=object())

            self.assertEqual(result["stage"], "dynamic_done")
            self.assertEqual(captured["repair"]["acceptance"], acceptance)
            self.assertEqual(captured["repair"]["max_rounds"], 3)
            self.assertEqual(captured["repair"]["repair_max_tokens"], 500)
            self.assertEqual(
                captured["staged"]["facts"]["environment_hints"], ["ensure br0"])
            for name in ("discovery.json", "staged.json",
                         "proposed-adapter.json", "repair.json",
                         "accepted-adapter.json", "result.json"):
                self.assertTrue((tmp / "out" / name).is_file(), name)
            self.assertEqual(result["pipeline"]["mode"], "local")

    def test_missing_acceptance_fails_before_repair(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg = tmp / "config.json"
            cfg.write_text("{}", encoding="utf-8")
            with patch.object(
                    pipeline.runner, "discover_runtime_adapter",
                    return_value={"status": "adapter_proposed",
                                  "staged": {"facts": {}},
                                  "adapter": {"actions": []}}), \
                    patch.object(
                        pipeline.runner, "run_new_firmware_with_repair",
                        side_effect=AssertionError("should not repair")):
                result = pipeline.run_local_pipeline(
                    str(tmp / "rootfs"), str(tmp / "reports"),
                    str(tmp / "rootfs/httpd"), str(cfg),
                    outdir=str(tmp / "out"), chat=object())
            self.assertEqual(result["stage"], "acceptance_required")
            self.assertIn("acceptance", result["error"])


class FakeRemote:
    def __init__(self):
        self.calls = []

    def run(self, script, timeout=420):
        self.calls.append(script)
        if "cat /tmp/mango-new-firmware-dynamic.json" in script:
            return 0, json.dumps({
                "stage": "dynamic_done", "record_count": 1,
                "positive_count": 0, "records": [],
                "positive_functions": [], "note": "discovery only"}), ""
        if "cat /tmp/mango-new-firmware-adapter-result.json" in script:
            return 0, json.dumps({"status": "accepted", "history": []}), ""
        return 0, "", ""


class TestSSHPipeline(unittest.TestCase):
    def test_accepted_adapter_reaches_remote_dynamic(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg = tmp / "config.json"
            cfg.write_text("{}", encoding="utf-8")
            fake_remote = FakeRemote()
            captured = {}

            class FakeLoop:
                def __init__(self, rootfs, staged, adapter, chat, **kw):
                    captured["loop_kw"] = kw
                    captured["loop_rootfs"] = rootfs

                def run(self):
                    return {"status": "accepted", "rounds": 1,
                            "elapsed_s": 0.1, "adapter": {"actions": []},
                            "trace": []}

            acceptance = [{"kind": "http_status", "status": 200}]
            with patch.object(
                    pipeline.runner, "discover_runtime_adapter",
                    return_value={"status": "adapter_proposed",
                                  "staged": {"facts": {}},
                                  "adapter": {"actions": []}}), \
                    patch.object(pipeline, "SSHRemote",
                                 return_value=fake_remote), \
                    patch("mango.dynamic.repair_loop.AutoRepairLoop", FakeLoop):
                result = pipeline.run_ssh_pipeline(
                    str(tmp / "rootfs"), "/remote/rootfs",
                    "/remote/reports", "/remote/rootfs/httpd", str(cfg),
                    outdir=str(tmp / "out"), ssh_target="u@host",
                    remote_repo="/remote/repo", sudo_password="pw",
                    acceptance=acceptance, hints=[], chat=object())

            self.assertEqual(result["stage"], "dynamic_done")
            self.assertEqual(result["pipeline"]["mode"], "ssh")
            self.assertEqual(result["runtime_repair"]["status"], "accepted")
            self.assertIs(captured["loop_kw"]["acceptance"], acceptance)
            self.assertTrue(callable(captured["loop_kw"]["attempt_fn"]))
            self.assertTrue(any(
                "mango.dynamic.new_firmware_runner" in s and
                "/remote/rootfs" in s and "--assume-live" in s
                for s in fake_remote.calls))
            self.assertTrue((tmp / "out" / "accepted-adapter.json").is_file())
            self.assertTrue((tmp / "out" / "result.json").is_file())

    def test_remote_attempt_runs_adapter_executor_with_snapshot(self):
        fake_remote = FakeRemote()
        attempt = pipeline._make_remote_attempt(
            fake_remote, remote_rootfs="/remote/rootfs",
            remote_repo="/remote/repo", password="pw",
            attempt_timeout=10, log=lambda *a: None)
        result = attempt({"actions": []})
        self.assertEqual(result["status"], "accepted")
        self.assertTrue(any(
            "mango.dynamic.adapter_executor" in s and "--snapshot" in s
            for s in fake_remote.calls))


if __name__ == "__main__":
    unittest.main()
