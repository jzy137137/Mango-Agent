"""Source classification and fwmap-style source induction."""
import unittest

from mango.analysis import source_catalog


class FakeIDA:
    def __init__(self, addresses, xrefs, code):
        self.addresses = addresses
        self.xrefs = xrefs
        self.code = code

    def execute(self, tool, args):
        if tool == "function_by_name":
            address = self.addresses.get(args.get("name"))
            return {"address": address} if address else {}
        if tool == "xrefs":
            return self.xrefs.get(args.get("address"), [])
        if tool == "decompile":
            return self.code.get(args.get("address"), "")
        raise AssertionError(tool)


def ref(caller, name=""):
    return {"type": "code", "function": {"address": caller, "name": name}}


class TestSourceCatalog(unittest.TestCase):
    def test_induce_source_by_call_sites_and_strings(self):
        ida = FakeIDA(
            addresses={"sub_GET": "0x5000"},
            xrefs={"0x5000": [ref("0x6000"), ref("0x6100"), ref("0x6200"),
                              ref("0x6300"), ref("0x6400")]},
            code={
                "0x5000": "char *sub_GET(int a1, char *a2) { return helper(a1, a2); }",
                "0x6000": '  v = sub_GET(a1, "lan_ip");',
                "0x6100": '  v = sub_GET(a1, "wan_ip");',
                "0x6200": '  v = sub_GET(a1, "dns_ip");',
                "0x6300": "  v = sub_GET(a1, other);",
                "0x6400": "  v = sub_GET(a1, other);",
            })
        self.assertEqual(source_catalog.classify(ida, "sub_GET"), "request_getter")

    def test_induce_source_needs_enough_distinct_strings(self):
        ida = FakeIDA(
            addresses={"sub_GET": "0x5000"},
            xrefs={"0x5000": [ref("0x6000"), ref("0x6100"), ref("0x6200"),
                              ref("0x6300"), ref("0x6400")]},
            code={
                "0x5000": "char *sub_GET(int a1, char *a2) { return helper(a1, a2); }",
                "0x6000": '  v = sub_GET(a1, "lan_ip");',
                "0x6100": '  v = sub_GET(a1, "wan_ip");',
                "0x6200": '  v = sub_GET(a1, "lan_ip");',
                "0x6300": '  v = sub_GET(a1, "wan_ip");',
                "0x6400": '  v = sub_GET(a1, "lan_ip");',
            })
        self.assertEqual(source_catalog.classify(ida, "sub_GET"), "unknown")

    def test_known_api_still_wins(self):
        ida = FakeIDA(addresses={}, xrefs={}, code={})
        self.assertEqual(source_catalog.classify(ida, "websGetVar"), "request_api")
        self.assertEqual(source_catalog.classify(ida, "nvram_get"), "config_api")

    def test_field_name_argument_is_weak_request_getter(self):
        ida = FakeIDA(addresses={"sub_X": "0x7000"}, xrefs={}, code={})
        self.assertEqual(source_catalog.classify(ida, "sub_X", ["a1", '"lan_ip"']),
                         "request_getter")


if __name__ == "__main__":
    unittest.main()
