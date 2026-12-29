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

    def test_scan_js_request_schemas_extracts_submit_object_fields(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "www/js").mkdir(parents=True)
            (root / "www/js/parental_control.js").write_text(
                'var pageModel = R.pageModel({setUrl: "goform/saveParentControlInfo"});\n'
                'var submitData = {};\n'
                'function checkParentData(){\n'
                '  var subObj = {"deviceId": mac, "deviceName": name, '
                '"enable": en, "time": start + "-" + end};\n'
                '  if (!enabled) { subObj = {"deviceId": mac, "enable": "0"}; }\n'
                '}\n', encoding="utf-8")
            schemas = pages.scan_js_request_schemas(root)
        self.assertEqual(schemas["/goform/saveParentControlInfo"],
                         ["deviceId", "deviceName", "enable", "time"])

    def test_scan_js_request_schemas_extracts_direct_post_object_fields(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "www/js").mkdir(parents=True)
            (root / "www/js/index.js").write_text(
                'var subObj = {"ssid": $("#ssid").val(), '
                '"wrlPassword": pwd, "power": power, '
                '"timeZone": timezone, "loginPwd": login};\n'
                'data = objTostring(subObj);\n'
                '// $.post("goform/fast_setting_pppoe_set", data, cb);\n'
                '$.getJSON("goform/getWanConnectStatus?" + Math.random(), '
                'function (obj) {\n'
                '  $.post("goform/fast_setting_wifi_set", data, cb);\n'
                '});\n', encoding="utf-8")
            schemas = pages.scan_js_request_schemas(root)
        self.assertEqual(schemas["/goform/fast_setting_wifi_set"],
                         ["ssid", "wrlPassword", "power", "timeZone", "loginPwd"])
        self.assertNotIn("/goform/fast_setting_pppoe_set", schemas)


if __name__ == "__main__":
    unittest.main()
