"""Sink induction (fwmap InduceSinks style) checks."""
import unittest

from mango.analysis import ctree_taint
from mango.analysis import sink_catalog


def ref(caller, caller_address, name=""):
    return {"type": "code", "address": caller,
            "function": {"name": caller_address[1], "address": caller_address[0]}}


class FakeIDA:
    def __init__(self, addresses, xrefs):
        self.addresses = addresses
        self.xrefs = xrefs

    def execute(self, tool, args):
        if tool == "function_by_name":
            address = self.addresses.get(args.get("name"))
            return {"address": address} if address else {}
        if tool == "xrefs":
            return self.xrefs.get(args.get("address"), [])
        raise AssertionError(tool)


class TestSinkCatalog(unittest.TestCase):
    def test_reverse_bfs_finds_wrappers_up_to_depth_two(self):
        ida = FakeIDA(
            addresses={"system": "0x100", "sub_wrap1": "0x200", "sub_wrap2": "0x300",
                       "sub_unrelated": "0x400"},
            xrefs={
                "0x100": [ref("0x200", ("0x200", "sub_wrap1")),
                          ref("0x400", ("0x400", "sub_unrelated"))],
                "0x200": [ref("0x300", ("0x300", "sub_wrap2"))],
                "0x300": [],
                "0x400": [ref("0x300", ("0x300", "sub_wrap2"))],
            })
        mapping = sink_catalog.induced(ida)
        self.assertEqual(mapping.get("sub_wrap1"), "system")
        self.assertEqual(mapping.get("sub_wrap2"), "system")
        self.assertEqual(mapping.get("sub_unrelated"), "system")
        self.assertEqual(sink_catalog.classify(ida, "sub_wrap2"), "system")
        self.assertIsNone(sink_catalog.classify(ida, "system"))

    def test_no_seed_means_no_induced_sinks(self):
        ida = FakeIDA(addresses={}, xrefs={})
        self.assertEqual(sink_catalog.induced(ida), {})
        self.assertEqual(sink_catalog.coverage(ida)["induced_sinks"], 0)

    def test_wrapper_target_uses_induced_sink(self):
        ida = FakeIDA(
            addresses={"doSystemCmd": "0x100", "sub_wrap": "0x200"},
            xrefs={"0x100": [ref("0x200", ("0x200", "sub_wrap"))]})
        self.assertEqual(ctree_taint._wrapper_target(ida, "sub_wrap"), "doSystemCmd")


if __name__ == "__main__":
    unittest.main()
