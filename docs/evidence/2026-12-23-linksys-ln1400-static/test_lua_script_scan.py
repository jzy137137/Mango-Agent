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


if __name__ == "__main__":
    unittest.main()
