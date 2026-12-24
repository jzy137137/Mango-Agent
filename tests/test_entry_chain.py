"""Entry-chain reachability checks. All observations here are synthetic."""
import struct
import unittest

from mango.rules import entry_chain


class FakeIDA:
    """Minimal stand-in for agent.IDA: name -> address, xrefs, decompiled text."""

    def __init__(self):
        self.addresses = {"formSetX": "0x1000", "sub_help": "0x2000",
                          "sub_orphan": "0x4000", "sub_reg": "0x3000"}
        self.xrefs = {
            "0x1000": [{"type": "data", "address": "0x3004",
                        "function": {"name": "sub_reg", "address": "0x3000"}}],
            "0x2000": [{"type": "code", "address": "0x1010",
                        "function": {"name": "formSetX", "address": "0x1000"}}],
            "0x4000": [],
            "0x3000": [],
        }
        self.code = {
            "0x3000": '/* line: 0 */ int sub_reg()\n{\n  sub_171EC("SetX", (int)formSetX);\n}\n',
        }

    def execute(self, tool, args):
        if tool == "function_by_name":
            address = self.addresses.get(args["name"])
            return {"address": address} if address else {}
        if tool == "xrefs":
            return self.xrefs.get(args["address"], [])
        if tool == "decompile":
            return self.code.get(args["address"], "")
        if tool == "strings":
            return {"data": [{"address": hex(0x9000 + index), "string": f"/goform/Route{index}"}
                             for index in range(6)]}
        raise AssertionError(tool)


class TestEntryChain(unittest.TestCase):
    def setUp(self):
        self.ida = FakeIDA()

    def test_registered_handler_is_reachable(self):
        self.assertTrue(entry_chain.registered(self.ida, "formSetX"))
        self.assertTrue(entry_chain.reachable(self.ida, "formSetX", "0x1000"))

    def test_helper_called_by_registered_handler_is_reachable(self):
        self.assertFalse(entry_chain.registered(self.ida, "sub_help"))
        self.assertTrue(entry_chain.reachable(self.ida, "sub_help", "0x2000"))

    def test_function_without_callers_is_not_reachable(self):
        self.assertFalse(entry_chain.reachable(self.ida, "sub_orphan", "0x4000"))

    def test_deep_chain_can_be_limited(self):
        # depth=0 only trusts registration, not caller chains.
        self.assertFalse(entry_chain.reachable(self.ida, "sub_help", "0x2000", depth=0))

    def test_websformdefine_registration_without_int_cast(self):
        ida = FakeIDA()
        ida.addresses["formGetLoginInfo"] = "0x5000"
        ida.xrefs["0x5000"] = [
            {"type": "data", "address": "0x6000",
             "function": {"name": "formDefineTendDa", "address": "0x6000"}}]
        ida.code["0x6000"] = 'websFormDefine("getLoginInfo", formGetLoginInfo);'
        self.assertTrue(entry_chain.registered(ida, "formGetLoginInfo"))
        position = entry_chain.role(ida, "formGetLoginInfo")
        self.assertEqual(position["role"], "handler")
        self.assertEqual(position["strategy"], "registration")

    def test_int_cast_registration_with_route_strings(self):
        ida = FakeIDA()
        ida.addresses["R7WebsSecurityHandler"] = "0x8000"
        ida.xrefs["0x8000"] = [
            {"type": "data", "address": "0x8100",
             "function": {"name": "register_routes", "address": "0x8100"}}]
        ida.code["0x8100"] = (
            'sub_179A8(byte_DC618, 0u, 0, (int)R7WebsSecurityHandler, 1);\n'
            'sub_179A8("/goform", 0u, 0, (int)websFormHandler, 0);')
        self.assertTrue(entry_chain.registered(ida, "R7WebsSecurityHandler"))

    def test_strcmp_chain_dispatcher_call_is_reachable(self):
        ida = FakeIDA()
        ida.addresses["sub_handler"] = "0x7000"
        ida.addresses["router"] = "0x7100"
        ida.xrefs["0x7000"] = [
            {"type": "code", "address": "0x7104",
             "function": {"name": "router", "address": "0x7100"}}]
        ida.xrefs["0x7100"] = []
        ida.code["0x7100"] = (
            'if (strcmp(path, "/goform/SetX") == 0) { sub_handler(wp); }')
        position = entry_chain.role(ida, "sub_handler", "0x7000")
        self.assertEqual(position["role"], "handler_callee")
        self.assertEqual(position["strategy"], "strcmp-chain")
        self.assertEqual(position["confidence"], "low")

    def test_available_requires_route_strings(self):
        self.assertTrue(entry_chain.available(FakeIDA()))

        class NoStrings(FakeIDA):
            def execute(self, tool, args):
                if tool == "strings":
                    raise RuntimeError("unsupported")
                return super().execute(tool, args)

        self.assertFalse(entry_chain.available(NoStrings()))

    def test_data_table_handlers_are_recognized(self):
        class TableIDA(FakeIDA):
            def __init__(self):
                super().__init__()
                self.addresses.update({"handler_one": "0x5000", "handler_two": "0x5100"})
                self.base = 0x1000
                self.memory = bytearray(0x400)
                struct.pack_into("<6I", self.memory, 0x100,
                                 0x1400, 0, 0, 0x5000, 0x5100, 0)
                self.functions = [
                    {"address": "0x5000", "name": "handler_one", "size": "0x40"},
                    {"address": "0x5100", "name": "handler_two", "size": "0x40"},
                ]

            def metadata(self):
                return {"base": hex(self.base), "size": hex(len(self.memory))}

            def rpc(self, method, params):
                if method == "get_metadata":
                    return self.metadata()
                if method == "list_strings_filter":
                    if params.get("offset", 0) > 0:
                        return {"data": [], "next_offset": None}
                    return {"data": [{"address": "0x1400", "string": "test.asp"}],
                            "next_offset": None}
                if method == "read_memory_bytes":
                    start = int(params["memory_address"], 0) - self.base
                    size = int(params["size"])
                    chunk = self.memory[start:start + size] if start >= 0 else b""
                    return " ".join(f"0x{b:02x}" for b in chunk)
                raise AssertionError(method)

            def execute(self, tool, args):
                if tool == "functions":
                    return {"data": self.functions, "next_offset": None}
                return super().execute(tool, args)

        ida = TableIDA()
        handlers = entry_chain.table_handlers(ida)
        names = {item["name"] for item in handlers.values()}
        self.assertEqual(names, {"handler_one", "handler_two"})
        position = entry_chain.role(ida, "handler_one", "0x5000")
        self.assertEqual(position["role"], "handler")
        self.assertEqual(position["strategy"], "data-table")
        self.assertTrue(entry_chain.available(ida))

    def test_data_table_handlers_with_pattern_routes_are_recognized(self):
        class PatternIDA(FakeIDA):
            def __init__(self):
                super().__init__()
                self.addresses.update({"handler_backdoor": "0x5200",
                                       "handler_wps": "0x5300"})
                self.base = 0x1000
                self.memory = bytearray(0x700)
                self.memory[0x400:0x409] = b"test.asp\x00"
                self.memory[0x410:0x41a] = b"backdoor*\x00"
                self.memory[0x420:0x42d] = b"wps/wps.asp*\x00"
                struct.pack_into("<6I", self.memory, 0x100,
                                 0x1400, 0, 0, 0x5000, 0x5100, 0)
                struct.pack_into("<6I", self.memory, 0x200,
                                 0x1410, 0, 0x5200, 0, 0, 0)
                # pointer to the suffix "wps.asp*" inside "wps/wps.asp*"
                struct.pack_into("<6I", self.memory, 0x230,
                                 0x1424, 0, 0, 0x5300, 0, 0)
                self.functions = [
                    {"address": "0x5000", "name": "handler_one", "size": "0x40"},
                    {"address": "0x5100", "name": "handler_two", "size": "0x40"},
                    {"address": "0x5200", "name": "handler_backdoor", "size": "0x40"},
                    {"address": "0x5300", "name": "handler_wps", "size": "0x40"},
                ]

            def metadata(self):
                return {"base": hex(self.base), "size": hex(len(self.memory))}

            def rpc(self, method, params):
                if method == "get_metadata":
                    return self.metadata()
                if method == "list_strings_filter":
                    if params.get("offset", 0) > 0:
                        return {"data": [], "next_offset": None}
                    return {"data": [{"address": "0x1400", "string": "test.asp"}],
                            "next_offset": None}
                if method == "read_memory_bytes":
                    start = int(params["memory_address"], 0) - self.base
                    size = int(params["size"])
                    chunk = self.memory[start:start + size] if start >= 0 else b""
                    return " ".join(f"0x{b:02x}" for b in chunk)
                raise AssertionError(method)

            def execute(self, tool, args):
                if tool == "functions":
                    return {"data": self.functions, "next_offset": None}
                return super().execute(tool, args)

        ida = PatternIDA()
        handlers = entry_chain.table_handlers(ida)
        routes = {item["name"]: item["route"] for item in handlers.values()}
        self.assertEqual(routes.get("handler_one"), "test.asp")
        self.assertEqual(routes.get("handler_two"), "test.asp")
        self.assertEqual(routes.get("handler_backdoor"), "backdoor*")
        self.assertEqual(routes.get("handler_wps"), "wps.asp*")

    def test_route_shape_rejects_mime_types(self):
        self.assertFalse(entry_chain._route_like("image/gif"))
        self.assertFalse(entry_chain._route_like("text/html"))
        self.assertTrue(entry_chain._route_like("/goform/SetX"))
        self.assertTrue(entry_chain._route_like("backdoor*"))
        self.assertTrue(entry_chain._route_like("goform/wizardset*"))

    def test_named_main_with_data_pointer_table_is_a_multicall_entry(self):
        ida = FakeIDA()
        ida.addresses["setx_main"] = "0x9000"
        ida.xrefs["0x9000"] = [
            {"type": "data", "address": "0x9100", "function": None}]
        position = entry_chain.role(ida, "setx_main", "0x9000")
        self.assertEqual(position["role"], "handler")
        self.assertEqual(position["strategy"], "named-main")
        self.assertEqual(position["confidence"], "low")
        self.assertTrue(entry_chain.reachable(ida, "setx_main", "0x9000"))

    def test_named_main_without_data_reference_is_not_a_multicall_entry(self):
        ida = FakeIDA()
        ida.addresses["orphan_main"] = "0x9200"
        ida.xrefs["0x9200"] = []
        self.assertEqual(
            entry_chain.role(ida, "orphan_main", "0x9200")["role"],
            "unreachable")
        ida.xrefs["0x9200"] = [
            {"type": "code", "address": "0x9210",
             "function": {"name": "helper", "address": "0x9210"}}]
        self.assertEqual(
            entry_chain.role(ida, "orphan_main", "0x9200")["role"],
            "unreachable")

    def test_plain_main_and_other_names_do_not_use_multicall_entry(self):
        ida = FakeIDA()
        ida.addresses["main"] = "0x9300"
        ida.xrefs["0x9300"] = [
            {"type": "data", "address": "0x9310", "function": None}]
        self.assertEqual(
            entry_chain.role(ida, "main", "0x9300")["role"], "unreachable")
        ida.addresses["not_a_main_helper"] = "0x9400"
        ida.xrefs["0x9400"] = [
            {"type": "data", "address": "0x9410", "function": None}]
        self.assertEqual(
            entry_chain.role(ida, "not_a_main_helper", "0x9400")["role"],
            "unreachable")

    def test_image_bytes_prefers_filesize_over_wrapped_metadata_size(self):
        class HugeSizeIDA(FakeIDA):
            def __init__(self):
                super().__init__()
                self.read_sizes = []

            def metadata(self):
                # DIR-825 2.10 reports a >250MB size for a 0x84970-byte MIPS
                # image.  Scanning that wrapped range made every Study take
                # minutes; the file-backed size is the useful scan bound.
                return {"base": "0x1000", "size": "0xfcf0e10",
                        "filesize": "0x400"}

            def rpc(self, method, params):
                if method == "read_memory_bytes":
                    self.read_sizes.append(int(params["size"]))
                    return ""
                raise AssertionError(method)

        ida = HugeSizeIDA()
        base, raw = entry_chain._image_bytes(ida)
        self.assertEqual(base, 0x1000)
        self.assertEqual(len(raw), 0x400)
        self.assertEqual(ida.read_sizes, [0x400])


if __name__ == "__main__":
    unittest.main()
