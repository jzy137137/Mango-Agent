import hashlib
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

    def test_cve_2021_37388_scenario_registered(self):
        self.assertIn("cve_2021_37388_ping_ipaddr_overflow", d.CVE_SCENARIOS)
        self.assertEqual(d.ping_overflow_payload(201), "A" * 201)
        self.assertEqual(d.ping_overflow_payload(100), "A" * 100)

    def test_prepare_nvram_copies_default(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "etc").mkdir()
            (root / "etc" / "nvram.default").write_text("admin_username=admin\n")
            d._prepare_nvram(root)
            self.assertEqual((root / "var" / "etc" / "nvram.conf").read_text(),
                             "admin_username=admin\n")

    def test_detect_profile_checks_sbin_httpd_hash(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            httpd = root / "sbin" / "httpd"
            httpd.parent.mkdir()
            httpd.write_bytes(b"dir615-test-httpd")
            old = d.PROFILE["httpd_sha256"]
            try:
                d.PROFILE["httpd_sha256"] = hashlib.sha256(b"dir615-test-httpd").hexdigest()
                self.assertEqual(d.detect_profile(root)["name"],
                                 "D-Link DIR-615 C2 3.03RUB21beta06")
                d.PROFILE["httpd_sha256"] = "0" * 64
                with self.assertRaises(ValueError):
                    d.detect_profile(root)
            finally:
                d.PROFILE["httpd_sha256"] = old


if __name__ == "__main__":
    unittest.main()
