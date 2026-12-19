"""Tests for QEMU exec-coverage parsing and command construction."""
import unittest

from mango.dynamic import dynamic_coverage as cov


class TestDynamicCoverage(unittest.TestCase):
    def test_parse_trace_uses_guest_pc_field(self):
        text = "\n".join([
            "Trace 0: 0x7f00 [00000480/0000f980/00000480/00000200] ",
            "Trace 0: 0x7f10 [00000480/0000ec24/00000480/00000200] ",
            "Trace 0: 0x7f20 [00000480/0000f980/00000480/00000200] ",
        ])
        self.assertEqual(cov.parse_pcs(text), {0xf980, 0xec24})
        self.assertEqual(cov.parse_pcs(""), set())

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


if __name__ == "__main__":
    unittest.main()
