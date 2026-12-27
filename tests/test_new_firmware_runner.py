"""Tests for the new-firmware runtime->auto_loop connector."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from mango.dynamic import new_firmware_runner


class TestNewFirmwareRunner(unittest.TestCase):
    def test_queued_folders_skips_reports_without_queue(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, queue in (("a", [{"chain_index": 0}]), ("b", [])):
                (root / name).mkdir()
                (root / name / "report.json").write_text(
                    json.dumps({"function": name, "dynamic_queue": queue}), encoding="utf-8")
            self.assertEqual([p.name for p in new_firmware_runner._queued_folders(root)], ["a"])

    def test_discover_runtime_adapter_calls_staged_then_composer(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "config.json"
            cfg.write_text("{}", encoding="utf-8")
            with patch("mango.dynamic.staged_discovery.StagedDiscoveryAgent") as staged_cls, \
                    patch("mango.dynamic.adapter_composer.AdapterComposer") as comp_cls, \
                    patch("mango.dynamic.discovery_agent.DiscoveryWorkspace") as ws_cls:
                staged_cls.return_value.run.return_value = {
                    "status": "facts_extracted", "service_script": "etc/rc.d/rcS"}
                comp_cls.return_value.compose.return_value = {
                    "status": "adapter_proposed", "adapter": {"actions": []}}
                out = new_firmware_runner.discover_runtime_adapter(
                    tmp, cfg, log=lambda *a: None)
        self.assertEqual(out["status"], "adapter_proposed")
        staged_cls.assert_called_once()
        comp_cls.assert_called_once()
        comp_cls.return_value.compose.assert_called_once_with(
            {"status": "facts_extracted", "service_script": "etc/rc.d/rcS"})
        ws_cls.assert_called_once_with(tmp)


if __name__ == "__main__":
    unittest.main()
