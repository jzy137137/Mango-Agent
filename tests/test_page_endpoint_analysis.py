import tempfile
import unittest
from pathlib import Path

from mango.analysis import page_endpoint_analysis as pages


class TestPageForms(unittest.TestCase):
    def test_scan_forms_extracts_static_hidden_defaults(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "www").mkdir()
            (root / "www/do_wps.asp").write_text(
                '<form id="f" method="post" action="set_sta_enrollee_pin.cgi">'
                '<input type="hidden" name="html_response_page" value="do_wps_save.asp">'
                '<input type="hidden" name="html_response_return_page" value="do_wps.asp">'
                '<input type="hidden" name="reboot_type" value="none">'
                '<input type="hidden" name="wps_configured_mode" value="<% token %>">'
                '<input type="hidden" name="csrf_token" value="secret">'
                '<input type="text" name="wps_sta_enrollee_pin">'
                '</form>', encoding="utf-8")
            forms = pages.scan_forms(root)
        self.assertEqual(len(forms), 1)
        form = forms[0]
        self.assertEqual(form["endpoint"], "/set_sta_enrollee_pin.cgi")
        self.assertEqual(form["method"], "POST")
        self.assertIn("wps_sta_enrollee_pin", form["fields"])
        self.assertEqual(
            form["hidden_defaults"],
            {"html_response_page": "do_wps_save.asp",
             "html_response_return_page": "do_wps.asp",
             "reboot_type": "none"})


if __name__ == "__main__":
    unittest.main()
