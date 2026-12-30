"""Tests for QEMU exec-coverage parsing and command construction."""
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from mango.dynamic import dynamic_coverage as cov
from mango.dynamic import dynamic_bof_offset, dynamic_runner


class TestDynamicCoverage(unittest.TestCase):
    def test_parse_trace_uses_guest_pc_field(self):
        text = "\n".join([
            "Trace 0: 0x7f00 [00000480/0000f980/00000480/00000200] ",
            "Trace 0: 0x7f10 [00000480/0000ec24/00000480/00000200] ",
            "Trace 0: 0x7f20 [00000480/0000f980/00000480/00000200] ",
        ])
        self.assertEqual(cov.parse_pcs(text), {0xf980, 0xec24})
        self.assertEqual(cov.parse_pcs(""), set())

    def test_parse_edges_groups_transitions_by_trace_stream(self):
        text = "\n".join([
            "Trace 0: 0x7f00 [00000480/0000f980/00000480/00000200] ",
            "Trace 0: 0x7f10 [00000480/0000ec24/00000480/00000200] ",
            "Trace 0: 0x7f20 [00000480/0000f980/00000480/00000200] ",
            "Trace 0: 0x7f30 [00000480/0000f980/00000480/00000200] ",
            "Trace 1: 0x7f40 [00000480/00001000/00000480/00000200] ",
            "Trace 1: 0x7f50 [00000480/00002000/00000480/00000200] ",
        ])
        self.assertEqual(cov.parse_edges(text), {
            (0xf980, 0xec24),
            (0xec24, 0xf980),
            (0x1000, 0x2000),
        })
        self.assertNotIn((0xf980, 0x1000), cov.parse_edges(text))
        self.assertEqual(cov.parse_edges(""), set())

    def test_coverage_command_adds_optional_filter_before_program(self):
        runtime = {"root": "/rootfs", "guest_qemu": "/.mango_qemu",
                   "guest_bin": "/bin/httpd"}
        command = cov.coverage_command(runtime, ["-p", "80"], "/tmp/trace.log",
                                       dfilter="0x8000..0xefce0")
        self.assertEqual(command[0], "chroot")
        self.assertEqual(command[2], "/.mango_qemu")
        self.assertIn("exec,nochain", command)
        self.assertEqual(command[command.index("-dfilter") + 1], "0x8000..0xefce0")
        self.assertLess(command.index("-D"), command.index("/bin/httpd"))
        self.assertEqual(command[-2:], ["-p", "80"])
        plain = cov.coverage_command(runtime, [], "/tmp/trace.log")
        self.assertNotIn("-dfilter", plain)

    def test_collect_for_request_kills_daemonized_guest(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "tmp").mkdir()
            runtime = {
                "root": str(root), "qemu": str(root / ".mango_qemu"),
                "guest_qemu": "/.mango_qemu", "guest_bin": "/bin/webs",
                "env": {},
            }
            proc = mock.Mock()
            proc.poll.return_value = None
            with mock.patch.object(dynamic_bof_offset, "prepare_runtime",
                                   return_value=(runtime, "")), \
                    mock.patch.object(dynamic_bof_offset, "_wait_service",
                                      return_value=(True, "", "")), \
                    mock.patch.object(dynamic_bof_offset, "_send_payload",
                                      return_value=(True, "")), \
                    mock.patch.object(dynamic_bof_offset, "_kill"), \
                    mock.patch.object(dynamic_runner,
                                      "_kill_guest") as kill_guest, \
                    mock.patch.object(cov.subprocess, "Popen",
                                      return_value=proc), \
                    mock.patch.object(cov.time, "sleep"):
                result = cov.collect_for_request(
                    {"method": "GET", "path": "/"}, arch="mipsel",
                    rootfs=str(root), binary="/bin/webs",
                    host="127.0.0.1", port=80, timeout=0.1,
                    startup_args=[])
        self.assertTrue(result["ok"])
        kill_guest.assert_called_once_with("/bin/webs")

    def test_collect_for_request_replays_pre_requests_and_merges_cookie(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "tmp").mkdir()
            runtime = {
                "root": str(root), "qemu": str(root / ".mango_qemu"),
                "guest_qemu": "/.mango_qemu", "guest_bin": "/bin/webs",
                "env": {},
            }
            proc = mock.Mock()
            proc.poll.return_value = None
            with mock.patch.object(dynamic_bof_offset, "prepare_runtime",
                                   return_value=(runtime, "")), \
                    mock.patch.object(dynamic_bof_offset, "_wait_service",
                                      return_value=(True, "bootstrap=1", "")), \
                    mock.patch.object(cov, "_send_pre_requests",
                                      return_value=(True, "",
                                                    "bootstrap=1; auth=1")) as pre, \
                    mock.patch.object(dynamic_bof_offset, "_send_payload",
                                      return_value=(True, "")) as send, \
                    mock.patch.object(dynamic_bof_offset, "_kill"), \
                    mock.patch.object(dynamic_runner, "_kill_guest"), \
                    mock.patch.object(cov.subprocess, "Popen",
                                      return_value=proc), \
                    mock.patch.object(cov.time, "sleep"):
                result = cov.collect_for_request(
                    {"method": "GET", "path": "/"}, arch="mipsel",
                    rootfs=str(root), binary="/bin/webs",
                    host="127.0.0.1", port=80, timeout=0.1,
                    startup_args=[], pre_requests={"steps": [{"method": "POST",
                                                              "path": "/login"}]})
        self.assertTrue(result["ok"])
        pre.assert_called_once()
        cookie = send.call_args.args[3]
        self.assertIn("bootstrap=1", cookie)
        self.assertIn("auth=1", cookie)


if __name__ == "__main__":
    unittest.main()
