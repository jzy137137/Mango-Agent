import struct
import tempfile
import unittest
from pathlib import Path

from mango.analysis import route_callers


def i_type(opcode, rs, rt, immediate):
    return ((opcode << 26) | (rs << 21) | (rt << 16)
            | (immediate & 0xffff))


def r_type(rs, rt, rd, funct):
    return (rs << 21) | (rt << 16) | (rd << 11) | funct


class TestRouteCallers(unittest.TestCase):
    def test_route_handler_calls_target_through_got(self):
        target = 0x400080
        shared = 0x400040
        handler_a = 0x400100
        handler_b = 0x400200
        got_base = 0x10000100
        # PIC prologue: 0x0fc00000 + handler_a + 0 = got_base.
        delta = got_base - handler_a
        image = bytearray(0x1000)
        image[:16] = b"\x7fELF\x01\x02\x01" + b"\x00" * 9
        struct.pack_into(">HHIIIIIHHHHHH", image, 16,
                         2, 8, 1, 0x400000, 52, 0, 0,
                         52, 32, 2, 0, 0, 0)
        struct.pack_into(">8I", image, 52, 1, 0x100, 0x400000, 0x400000,
                         0x400, 0x400, 5, 0x1000)
        struct.pack_into(">8I", image, 84, 1, 0x600, 0x10000000, 0x10000000,
                         0x400, 0x400, 6, 0x1000)

        def code(address, words):
            offset = 0x100 + (address - 0x400000)
            for index, word in enumerate(words):
                struct.pack_into(">I", image, offset + index * 4, word)

        ret = [r_type(31, 0, 0, 0x08), 0]
        code(target, ret)
        code(shared, ret)
        code(handler_a, [
            i_type(0x0f, 0, 28, delta >> 16),
            i_type(0x09, 28, 28, delta & 0xffff),
            r_type(28, 25, 28, 0x21),
            i_type(0x23, 28, 25, 0x10),
            r_type(25, 0, 31, 0x09),
            0,
            *ret,
        ])
        code(handler_b, ret)
        struct.pack_into(">I", image, 0x600 + 0x110, target)
        route_strings = (0x10000200, 0x10000220)
        image[0x800:0x807] = b"a.cgi*\x00"
        image[0x820:0x827] = b"b.cgi*\x00"
        struct.pack_into(">6I", image, 0x780, route_strings[0], 0, 0,
                         shared, handler_a, shared)
        struct.pack_into(">6I", image, 0x798, route_strings[1], 0, 0,
                         shared, handler_b, shared)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "mini.elf"
            path.write_bytes(image)
            routes = route_callers.calling_routes(
                str(path), hex(target), "set_basic_api")
            other = route_callers.calling_routes(
                str(path), hex(0x400300), "other")
        self.assertEqual([item["endpoint"] for item in routes], ["/a.cgi"])
        self.assertEqual(routes[0]["handler_address"], hex(target))
        self.assertEqual(routes[0]["method"], "m2-structured-table-caller")
        self.assertEqual(routes[0]["evidence"]["route_handler_address"],
                         hex(handler_a))
        self.assertEqual(other, [])

    def test_arm_handler_direct_and_multihop_calls(self):
        target = 0x10080
        helper = 0x100C0
        handler_a = 0x10100
        handler_b = 0x10200
        shared = 0x10300
        image = bytearray(0x1000)
        # Little-endian ELF32, EM_ARM, two PT_LOAD segments whose VA span
        # (0x10000..0x10400) exceeds the file size (0x800).
        image[:16] = b"\x7fELF\x01\x01\x01" + b"\x00" * 9
        struct.pack_into("<HHIIIIIHHHHHH", image, 16,
                         2, 40, 1, 0x10000, 52, 0, 0,
                         52, 32, 2, 0, 0, 0)
        struct.pack_into("<8I", image, 52, 1, 0x100, 0x10000, 0x10000,
                         0x400, 0x400, 5, 0x1000)
        struct.pack_into("<8I", image, 84, 1, 0x600, 0x20000, 0x20000,
                         0x200, 0x200, 6, 0x1000)

        def code(address, words):
            offset = 0x100 + (address - 0x10000)
            for index, word in enumerate(words):
                struct.pack_into("<I", image, offset + index * 4, word)

        def bl(pc, destination):
            offset = (destination - (pc + 8)) >> 2
            return 0xEB000000 | (offset & 0xFFFFFF)

        bx_lr = 0xE12FFF1E
        code(target, [bx_lr])
        code(helper, [bl(helper, target), bx_lr])
        code(handler_a, [bl(handler_a, helper), bx_lr])
        code(handler_b, [bl(handler_b, target), bx_lr])
        code(shared, [bx_lr])
        image[0x700:0x707] = b"a.cgi*\x00"
        image[0x720:0x727] = b"b.cgi*\x00"
        struct.pack_into("<6I", image, 0x680, 0x20100, 0, 0,
                         shared, handler_a, shared)
        struct.pack_into("<6I", image, 0x698, 0x20120, 0, 0,
                         shared, handler_b, shared)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "arm.elf"
            path.write_bytes(image)
            starts = [target, helper, handler_a, handler_b, shared]
            routes = route_callers.calling_routes(
                str(path), hex(target), "helper", function_starts=starts,
                max_depth=3)
            direct_only = route_callers.calling_routes(
                str(path), hex(helper), "helper", function_starts=starts,
                max_depth=1)
        by_endpoint = {item["endpoint"]: item for item in routes}
        self.assertEqual(set(by_endpoint), {"/a.cgi", "/b.cgi"})
        self.assertEqual(by_endpoint["/a.cgi"]["evidence"]["route_handler_address"],
                         hex(handler_a))
        self.assertEqual(by_endpoint["/a.cgi"]["evidence"]["hop_count"], 2)
        self.assertEqual(by_endpoint["/b.cgi"]["evidence"]["hop_count"], 1)
        self.assertEqual(direct_only[0]["endpoint"], "/a.cgi")


if __name__ == "__main__":
    unittest.main()
