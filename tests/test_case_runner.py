"""Tests for the one-command firmware case runner."""
import json
import signal
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from mango.dynamic import case_runner


class TestCaseRunner(unittest.TestCase):
    def test_score_positive_missing_and_untested(self):
        with tempfile.TemporaryDirectory() as tmp:
            truth = Path(tmp) / "truth.json"
            truth.write_text(json.dumps(
                {"functions": {"A": [], "B": [], "C": []}}), encoding="utf-8")
            out = case_runner._score(truth, [
                {"function": "a", "status": "positive"},
                {"function": "B", "status": "no_positive"},
            ])
        self.assertEqual(out["old_positive"], 3)
        self.assertEqual(out["truth_tested"], 2)
        self.assertEqual(out["positive_functions"], ["a"])
        self.assertEqual(out["missing"], ["b"])
        self.assertEqual(out["truth_untested"], ["c"])
        self.assertEqual(out["recall_on_tested_truth"], 0.5)

    def test_case_manifests_have_required_fields(self):
        cases = sorted(case_runner.CASES_DIR.glob("*.json"))
        self.assertEqual(len(cases), 6)
        for path in cases:
            case = json.loads(path.read_text(encoding="utf-8"))
            for key in ("id", "name", "adapter", "rootfs", "binary",
                        "reports", "truth"):
                self.assertIn(key, case)
            self.assertTrue(case_runner._path(case["truth"]).is_file())

    def test_unknown_case_is_rejected(self):
        with self.assertRaises(SystemExit):
            case_runner.load_case("not-a-real-case")

    def test_dir816l_boot_timeout_cleans_up_process_group(self):
        proc = Mock()
        proc.poll.return_value = None
        with patch.object(case_runner.subprocess, "Popen", return_value=proc), \
                patch.object(case_runner.time, "monotonic",
                             side_effect=[0, 1000]), \
                patch.object(case_runner, "_port_open", return_value=False), \
                patch.object(case_runner, "_stop_dir816l") as stop:
            with self.assertRaises(RuntimeError):
                case_runner._boot_dir816l({"rootfs": "."})
        stop.assert_called_once()
        self.assertIs(stop.call_args.kwargs["proc"], proc)

    def test_dir816l_waits_for_upnp_udp_listener(self):
        proc = Mock()
        proc.poll.return_value = None
        with patch.object(case_runner.subprocess, "Popen", return_value=proc), \
                patch.object(case_runner.time, "monotonic",
                             side_effect=[0, 0, 1000]), \
                patch.object(case_runner.time, "sleep"), \
                patch.object(case_runner, "_port_open", return_value=True), \
                patch.object(case_runner, "_udp_port_listening",
                             return_value=False), \
                patch.object(case_runner, "_stop_dir816l") as stop:
            with self.assertRaises(RuntimeError):
                case_runner._boot_dir816l({"rootfs": "."})
        stop.assert_called_once()

    def test_udp_port_listener_parser(self):
        proc = Mock(stdout=(
            "UNCONN 0 0 0.0.0.0%br0:1900 0.0.0.0:*\n"
            "UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:*\n"))
        with patch.object(case_runner.subprocess, "run", return_value=proc):
            self.assertTrue(case_runner._udp_port_listening(1900))
            self.assertFalse(case_runner._udp_port_listening(19000))

    def test_dir816l_cleanup_kills_boot_group_and_mips_processes(self):
        proc = Mock()
        proc.pid = 1234
        proc.poll.return_value = None
        pgrep = Mock(stdout="10\n20\n")
        with patch.object(case_runner.signal, "SIGKILL", 9, create=True), \
                patch.object(case_runner.os, "killpg", create=True) as killpg, \
                patch.object(case_runner.os, "kill") as kill, \
                patch.object(case_runner.subprocess, "run",
                             return_value=pgrep):
            case_runner._stop_dir816l(proc=proc, log=lambda *a: None)
        killpg.assert_called_once_with(1234, 9)
        self.assertEqual([call.args[0] for call in kill.call_args_list],
                         [10, 20])

    def test_dir816l_boot_failure_enters_runner_cleanup(self):
        with patch.object(case_runner, "_boot_dir816l",
                          side_effect=RuntimeError("boot failed")), \
                patch.object(case_runner, "_stop_dir816l") as stop:
            with self.assertRaises(RuntimeError):
                case_runner._run_dir816l_rcs({}, Path("."), Path("."))
        stop.assert_called_once()


if __name__ == "__main__":
    unittest.main()
