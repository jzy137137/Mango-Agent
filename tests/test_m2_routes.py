import struct
import tempfile
import unittest
from pathlib import Path

from mango.analysis import m2_routes


class FakeIDA:
    def execute(self, tool, args):
        if tool == "strings":
            return {"data": [{"address": "0x1", "string": "/goform/a"},
                             {"address": "0x2", "string": "/goform/b"}]}
        if tool == "xrefs":
            return [{"function": {"name": "websFormDefine"}},
                    {"function": {"name": "R7WebsSecurityHandler"}}]
        raise AssertionError(tool)


class TestM2Routes(unittest.TestCase):
    def test_collects_routes(self):
        data = m2_routes.build(FakeIDA())
        self.assertEqual(data["total"], 2)
        self.assertEqual(data["routes"][0]["route"], "/goform/a")

    def test_xref_is_not_a_handler(self):
        route = {"route": "/goform/a", "string_address": "0x1"}
        mapped = m2_routes.map_route(FakeIDA(), route)
        self.assertEqual(mapped["mapping_status"], "candidate_registration")
        self.assertIsNone(mapped["handler"])

    def test_structured_table_finds_varying_handler_slot(self):
        class StructuredIDA:
            def execute(self, tool, args):
                if tool == "functions":
                    return {"data": [
                        {"address": "0x4000f0", "name": "shared_pre_post"},
                        {"address": "0x400010", "name": "handler_a"},
                        {"address": "0x400020", "name": "handler_b"},
                    ]}
                raise AssertionError(tool)

        # A tiny ELF32 little-endian image with one code and one data segment.
        image = bytearray(0x1000)
        image[:16] = b"\x7fELF\x01\x01\x01" + b"\x00" * 9
        struct.pack_into("<HHIIIIIHHHHHH", image, 16, 2, 3, 1, 0x400000,
                         52, 0, 0, 52, 32, 2, 0, 0, 0)
        struct.pack_into("<8I", image, 52, 1, 0x100, 0x400000, 0x400000,
                         0x100, 0x100, 5, 0x1000)
        struct.pack_into("<8I", image, 84, 1, 0x300, 0x10000000, 0x10000000,
                         0x600, 0x600, 6, 0x1000)
        image[0x400:0x40a] = b"a.cgi*\x00\x00\x00\x00"
        image[0x420:0x42a] = b"b.cgi*\x00\x00\x00\x00"
        # Six-word rows: route, content type, headers, shared callback,
        # handler, shared callback. Only the handler slot varies.
        struct.pack_into("<6I", image, 0x300, 0x10000100, 0, 0, 0x4000f0,
                         0x400010, 0x4000f0)
        struct.pack_into("<6I", image, 0x318, 0x10000120, 0, 0, 0x4000f0,
                         0x400020, 0x4000f0)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "mini.elf"
            path.write_bytes(image)
            mappings = m2_routes.structured_table_mappings(
                StructuredIDA(), str(path))
        self.assertEqual([(m["endpoint"], m["handler_address"]) for m in mappings],
                         [("/a.cgi", "0x400010"), ("/b.cgi", "0x400020")])
        self.assertEqual(mappings[0]["method"], "m2-structured-table")
        self.assertEqual(mappings[0]["mapping_status"], "found")


if __name__ == "__main__":
    unittest.main()
