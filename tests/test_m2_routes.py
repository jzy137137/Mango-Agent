import unittest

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


if __name__ == "__main__":
    unittest.main()
