import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from mango.dynamic import auto_loop


class TestAutoLoop(unittest.TestCase):
    def test_runs_environment_and_coverage_and_stops_cfmd(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / "dynamic.json").write_text(json.dumps({
                "measurements": {"rootfs": tmp, "host": "127.0.0.1", "port": 80},
                "results": []}), encoding="utf-8")
            cfmd = object()
            start = mock.Mock(return_value=(cfmd, "/tmp/log"))
            stop = mock.Mock()
            coverage = {"schema": "x", "function": "formSetCfm",
                        "positive_chains": [{"chain_index": 3}],
                        "chains": [{"chain_index": 3, "positive": True}]}
            with mock.patch.object(auto_loop.runtime_env, "ensure_proc_mounts"), \
                    mock.patch.object(auto_loop.runtime_env, "clear_stale_qemu_httpd",
                                      return_value=[]), \
                    mock.patch.object(auto_loop.runtime_env, "detect_requirements",
                                      return_value=[{"id": "cfmd"}]), \
                    mock.patch.object(auto_loop.runtime_env, "qemu_env",
                                      return_value={}), \
                    mock.patch.object(auto_loop.runtime_env, "start_cfmd", start), \
                    mock.patch.object(auto_loop.runtime_env, "stop_process", stop), \
                    mock.patch.object(auto_loop.dynamic_coverage_feedback,
                                      "run_for_folder", return_value=coverage) as fb:
                result = auto_loop.run_for_folder(
                    folder, dfilter="0x8000..0xefce0", log=lambda *a: None)
            self.assertEqual(result["status"], "positive")
            self.assertEqual(result["positive_chains"], [{"chain_index": 3}])
            start.assert_called_once()
            stop.assert_called_once_with(cfmd)
            self.assertTrue(fb.call_args.kwargs["include_known_positive"])
            saved = json.loads((folder / "auto-loop.json").read_text(encoding="utf-8"))
            self.assertEqual(saved["status"], "positive")
            self.assertNotIn("QEMU_SET_ENV", __import__("os").environ)

    def test_no_positive_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / "dynamic.json").write_text(json.dumps({
                "measurements": {"rootfs": tmp, "host": "127.0.0.1", "port": 80},
                "results": []}), encoding="utf-8")
            with mock.patch.object(auto_loop.runtime_env, "ensure_proc_mounts"), \
                    mock.patch.object(auto_loop.runtime_env, "clear_stale_qemu_httpd",
                                      return_value=[]), \
                    mock.patch.object(auto_loop.runtime_env, "detect_requirements",
                                      return_value=[]), \
                    mock.patch.object(auto_loop.dynamic_coverage_feedback,
                                      "run_for_folder",
                                      return_value={"function": "f",
                                                    "positive_chains": [],
                                                    "chains": []}):
                result = auto_loop.run_for_folder(folder, log=lambda *a: None)
            self.assertEqual(result["status"], "no_positive")


if __name__ == "__main__":
    unittest.main()
