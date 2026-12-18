import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from mango.tools.plugin_system import PluginRegistry


ROOT = Path(__file__).resolve().parents[1]
PLUGIN_PATH = ROOT / "plugins" / "dynamic" / "plugin.py"
SPEC = importlib.util.spec_from_file_location("dynamic_plugin_for_test", PLUGIN_PATH)
PLUGIN = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PLUGIN)


class TestDynamicPlugin(unittest.TestCase):
    def test_manifest_registers_dynamic_tools(self):
        registry = PluginRegistry()
        self.assertIn("dynamic", registry.plugins)
        expected = {"plugin.dynamic.validate", "plugin.dynamic.routes",
                    "plugin.dynamic.bof", "plugin.dynamic.observe"}
        self.assertTrue(expected.issubset(registry.tools))
        descriptions = registry.describe()
        self.assertTrue(any(plugin["name"] == "Dynamic validation tools"
                            for plugin in descriptions))
        self.assertEqual(registry.errors, [])

    def test_validate_handler_forwards_arguments(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / "report.json").write_text('{"binary": "x", "binary_sha256": ""}',
                                                encoding="utf-8")
            fake = {"measurements": {"runtime": "fake"}, "counts": {},
                    "verdicts": {}, "positive": 0,
                    "control": {"status": "no-crash"}, "env_broken": False}
            with patch("mango.dynamic.dynamic_runner.run_for_folder", return_value=fake) as runner:
                result = PLUGIN.validate_tool({
                    "run_dir": str(folder), "host": "192.168.0.1", "port": 81,
                    "bootstrap": "/main.html", "one_shot": True, "no_retry": True,
                    "timeout": 5,
                })
            kwargs = runner.call_args.kwargs
            self.assertEqual(kwargs["host"], "192.168.0.1")
            self.assertEqual(kwargs["port"], 81)
            self.assertEqual(kwargs["bootstrap_path"], "/main.html")
            self.assertTrue(kwargs["one_shot"])
            self.assertFalse(kwargs["retry_on_error"])
            self.assertEqual(kwargs["timeout"], 5.0)
            self.assertEqual(result["runtime"], "fake")

    def test_routes_handler_combines_explicit_and_report_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            binary = folder / "httpd"
            binary.write_bytes(b"x")
            (folder / "report.json").write_text(json.dumps({
                "binary": str(binary),
                "endpoints": [{"endpoint": "/goform/from-report"}],
            }), encoding="utf-8")
            with patch("mango.dynamic.dynamic_routes.probe_target",
                       return_value={"routes": {}}) as probe:
                PLUGIN.routes_tool({
                    "run_dir": str(folder), "binary": str(binary),
                    "paths": ["/explicit"], "host": "192.168.0.1",
                    "bootstrap": "/main.html", "method": "POST",
                    "timeout": 3,
                })
            args, kwargs = probe.call_args
            self.assertEqual(args[0], ["/explicit", "/goform/from-report"])
            self.assertEqual(kwargs["host"], "192.168.0.1")
            self.assertEqual(kwargs["bootstrap_path"], "/main.html")
            self.assertEqual(kwargs["method"], "POST")
            self.assertEqual(kwargs["timeout"], 3.0)

    def test_bof_and_observe_handlers_forward_arguments(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            with patch("mango.dynamic.dynamic_bof.run_for_folder",
                       return_value={"runtime": "fake", "results": [],
                                     "report_json": "bof.json",
                                     "report_md": "bof.md"}) as bof:
                PLUGIN.bof_tool({"run_dir": str(folder), "only": "f",
                                 "lo": 16, "hi": 512, "timeout": 4})
            self.assertEqual(bof.call_args.kwargs["only"], "f")
            self.assertEqual(bof.call_args.kwargs["hi"], 512)
            self.assertEqual(bof.call_args.kwargs["timeout"], 4.0)
            fake_observe = {"status": "observed", "service_started": True,
                            "health_ok": True, "resource_count": 1,
                            "resource_consistent": 1, "resource_mismatch": 0,
                            "errors": [], "report_json": "observation.json",
                            "report_md": "observation.md", "pack": None}
            with patch("mango.observation.dynamic_observe.run_for_folder",
                       return_value=fake_observe) as observe:
                PLUGIN.observe_tool({"run_dir": str(folder),
                                     "resources": ["/index.html"],
                                     "log_files": ["/var/log/messages"],
                                     "profile": "ac15-httpd",
                                     "pack": str(folder / "pack.zip"),
                                     "run_id": "r1"})
            self.assertEqual(observe.call_args.kwargs["resources"], ["/index.html"])
            self.assertEqual(observe.call_args.kwargs["log_files"],
                             ["/var/log/messages"])
            self.assertEqual(observe.call_args.kwargs["profile"], "ac15-httpd")
            self.assertEqual(observe.call_args.kwargs["run_id"], "r1")

    def test_bof_offset_handler_forwards_offset_options(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            fake = {"runtime": "qemu-gdb+arm", "gdb": "/usr/bin/gdb-multiarch",
                    "results": [{"function": "formX", "verdict": "hit",
                                 "results": [], "error": ""}],
                    "report_json": "bof-offset.json",
                    "report_md": "bof-offset.md"}
            with patch("mango.dynamic.dynamic_bof_offset.run_for_folder",
                       return_value=fake) as offset:
                output = PLUGIN.bof_tool({"run_dir": str(folder),
                                          "offset": True, "lengths": [128],
                                          "timeout": 4})
            self.assertEqual(offset.call_args.kwargs["lengths"], [128])
            self.assertEqual(offset.call_args.kwargs["timeout"], 4.0)
            self.assertEqual(output["gdb"], "/usr/bin/gdb-multiarch")


if __name__ == "__main__":
    unittest.main()
