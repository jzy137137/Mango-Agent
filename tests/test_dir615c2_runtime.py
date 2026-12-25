import urllib.parse
import tempfile
import unittest
from pathlib import Path

from mango.dynamic import dir615c2_runtime as d


class TestDir615C2Runtime(unittest.TestCase):
    def test_login_form_uses_frontend_base64_encoding(self):
        fields = urllib.parse.parse_qs(d.login_form("admin", ""), keep_blank_values=True)
        self.assertEqual(fields["login_name"], ["YWRtaW4="])
        self.assertEqual(fields["login_n"], ["YWRtaW4="])
        self.assertEqual(fields["login_pass"], [""])
        self.assertEqual(fields["log_pass"], [""])

    def test_marker_payload_uses_bin_echo_redirect(self):
        self.assertEqual(d.marker_payload("/tmp/x"),
                         "`/bin/echo PWNED>/tmp/x`")

    def test_scenarios_registered(self):
        self.assertIn("wps_pin_command_injection", d.SCENARIOS)
        self.assertIn("ntp_server_command_injection", d.SCENARIOS)
        self.assertEqual(d.SCENARIOS["wps_pin_command_injection"]["param"],
                         "wps_sta_enrollee_pin")
        self.assertEqual(d.SCENARIOS["ntp_server_command_injection"]["param"],
                         "ntp_server")

    def test_prepare_nvram_copies_default(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "etc").mkdir()
            (root / "etc" / "nvram.default").write_text("admin_username=admin\n")
            d._prepare_nvram(root)
            self.assertEqual((root / "var" / "etc" / "nvram.conf").read_text(),
                             "admin_username=admin\n")


if __name__ == "__main__":
    unittest.main()
