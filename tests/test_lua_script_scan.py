import tempfile
import unittest
from pathlib import Path

from mango.analysis import lua_script_scan


class TestLuaScriptScan(unittest.TestCase):
    def test_finds_input_format_execute_chain(self):
        text = "\n".join([
            "function _M.stopBlinkingNodeLed(sc, input)",
            "    local delay = '0'",
            "    if input.delayTimer then",
            "        delay = tostring(input.delayTimer)",
            "    end",
            "    local rc = os.execute(cmd:format(delay))",
            "end",
        ])
        out = lua_script_scan.scan_text(text, "setup.lua")
        self.assertEqual(len(out), 1)
        item = out[0]
        self.assertEqual(item["sink"], "os.execute")
        self.assertEqual(item["function"]["name"], "_M.stopBlinkingNodeLed")
        self.assertEqual({f["field"] for f in item["fields"]}, {"delayTimer"})
        self.assertEqual(item["confidence"], "high")

    def test_constant_only_execute_is_not_a_candidate(self):
        out = lua_script_scan.scan_text("os.execute('reboot')\n", "x.lua")
        self.assertEqual(out, [])

    def test_formvalue_input_is_recognized(self):
        text = "\n".join([
            "local function set_ssid()",
            "    local ssid = http.formvalue('ssid')",
            "    os.execute('iw dev wlan0 set ssid ' .. ssid)",
            "end",
        ])
        out = lua_script_scan.scan_text(text, "form.lua")
        self.assertEqual(len(out), 1)
        self.assertEqual({f["field"] for f in out[0]["fields"]}, {"ssid"})
        self.assertEqual(out[0]["sink"], "os.execute")

    def test_luci_http_formvalue_and_ngx_inputs_are_recognized(self):
        text = "\n".join([
            "local function run()",
            "    local name = luci.http.formvalue('ifname')",
            "    local q = ngx.req.get_uri_args()",
            "    local pin = ngx.var.arg_pin",
            "    io.popen('wpa_cli -i ' .. name .. ' wps_pin any ' .. pin)",
            "end",
        ])
        out = lua_script_scan.scan_text(text, "form.lua")
        self.assertEqual(len(out), 1)
        fields = {f["field"] for f in out[0]["fields"]}
        self.assertIn("ifname", fields)
        self.assertIn("arg_pin", fields)
        self.assertIn("uri_args", fields)

    def test_generic_formvalue_loop_is_a_review_candidate(self):
        text = "\n".join([
            "local function run()",
            "    for k, v in pairs(http.formvalue()) do",
            "        os.execute('echo ' .. v)",
            "    end",
            "end",
        ])
        out = lua_script_scan.scan_text(text, "form.lua")
        self.assertEqual(len(out), 1)
        self.assertEqual({f["field"] for f in out[0]["fields"]}, {"formvalue"})
        self.assertEqual(out[0]["confidence"], "high")

    def test_scan_root_finds_only_lua_sinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.lua").write_text(
                "function f(input)\n  local x = input.name\n  io.popen('echo ' .. x)\nend\n",
                encoding="utf-8")
            (root / "b.lua").write_text("os.execute('fixed')\n", encoding="utf-8")
            result = lua_script_scan.scan_root(root)
            self.assertEqual(result["files_seen"], 2)
            self.assertEqual(result["candidate_count"], 1)
            self.assertEqual(result["candidates"][0]["file"], "a.lua")

    def test_luci_route_is_mapped_to_candidate(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "controller.lua").write_text(
                "entry({\"admin\", \"mtk\", \"wifi\", \"set_country\"}, "
                "call(\"set_country\")).leaf = true\n"
                "function set_country()\n"
                "    local code = http.formvalue('country_code')\n"
                "    os.execute('mwctl set country=' .. code)\n"
                "end\n",
                encoding="utf-8")
            result = lua_script_scan.scan_root(root)
            self.assertEqual(result["candidate_count"], 1)
            self.assertEqual(
                result["candidates"][0]["route"],
                "/cgi-bin/luci/admin/mtk/wifi/set_country")
            self.assertEqual(
                result["routes"]["controller.lua"]["set_country"],
                "/cgi-bin/luci/admin/mtk/wifi/set_country")


if __name__ == "__main__":
    unittest.main()
