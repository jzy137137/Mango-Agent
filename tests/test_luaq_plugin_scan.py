import tempfile
import unittest
from pathlib import Path

from mango.analysis import luaq_plugin_scan


def _fake_luaq(strings):
    source = b"@./files/rpc/demo.lua\0"
    body = b"\x00" + b"\x00".join(
        item.encode("ascii") if isinstance(item, str) else item
        for item in strings)
    return (b"\x1bLuaQ\x00\x01\x04\x04\x04\x08\x04"
            + len(source).to_bytes(4, "little") + source + body)


class TestLuaQPluginScan(unittest.TestCase):
    def test_extracts_method_fields_and_command_sinks(self):
        data = _fake_luaq([
            "require", "cjson", "uci",
            "get_status", "update_langs", "set_lang",
            "io",
            "hour", "min", "week", "enable", "langs", "list", "gl_timer",
            "os", "execute", "ngx", "pipe", "spawn",
            "touch /etc/config/gl_langs",
        ])
        result = luaq_plugin_scan.scan_bytes(
            data, object_name="demo", file_name="usr/lib/oui-httpd/rpc/demo")
        self.assertEqual(result["source_path"], "./files/rpc/demo.lua")
        self.assertIn("update_langs", result["methods"])
        self.assertEqual(result["candidate_count"], 1)
        candidate = result["candidates"][0]
        self.assertEqual(candidate["method"], "update_langs")
        self.assertEqual(candidate["confidence"], "high")
        self.assertIn("os.execute", candidate["sinks"])
        self.assertIn("ngx.pipe.spawn", candidate["sinks"])
        for field in ("hour", "min", "week", "enable", "langs", "list"):
            self.assertIn(field, candidate["fields"])
        self.assertEqual(candidate["transport"]["object"], "demo")
        self.assertEqual(candidate["transport"]["method"], "update_langs")

    def test_scan_root_ignores_non_luaq_and_ranks_candidates(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rpc = root / "usr/lib/oui-httpd/rpc"
            rpc.mkdir(parents=True)
            (rpc / "demo").write_bytes(_fake_luaq([
                "require", "get_status", "update_langs", "io",
                "hour", "min", "week", "enable", "langs", "list",
                "os", "execute",
            ]))
            (rpc / "plugins.so").write_bytes(b"\x7fELF" + b"\0" * 20)
            result = luaq_plugin_scan.scan_root(root)
        self.assertEqual(result["files_seen"], 1)
        self.assertEqual(result["objects"], ["demo"])
        self.assertEqual(result["candidate_count"], 1)
        self.assertEqual(result["high_confidence"], 1)
        self.assertEqual(result["candidates"][0]["id"], "R001")
        self.assertEqual(result["candidates"][0]["source_path"],
                         "./files/rpc/demo.lua")

    def test_non_luaq_bytes_are_not_claimed(self):
        result = luaq_plugin_scan.scan_bytes(
            b"\x7fELF" + b"execute os hour min week".ljust(64, b"\0"),
            object_name="plugins.so")
        self.assertEqual(result["kind"], "not-luaq")
        self.assertEqual(result["candidates"], [])


if __name__ == "__main__":
    unittest.main()
