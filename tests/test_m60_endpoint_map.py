import unittest
from pathlib import Path

from mango.analysis import endpoint_import

ROOT = Path(__file__).resolve().parents[1]
MAP = ROOT / "data" / "dlink-m60-endpoint-map.json"


class TestM60EndpointMap(unittest.TestCase):
    def test_reviewed_map_covers_all_seven_endpoint_rows(self):
        rows = endpoint_import.load(MAP)
        self.assertEqual(len(rows), 7)
        self.assertTrue(all(row["mapping_status"] == "found" for row in rows))

    def test_flupl_restore_maps_to_sub_34c90(self):
        rows = endpoint_import.load(MAP, "0x34c90")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["endpoint"], "/flupl/restore")
        self.assertEqual(rows[0]["handler"], "sub_34C90")
        self.assertIn("reviewed", rows[0]["method"])

    def test_dhmapi_actions_map_to_client_info_handler(self):
        rows = endpoint_import.load(MAP, "0x4d430")
        self.assertEqual({row.get("action") for row in rows},
                         {"GetClientInfo", "GetClientInfov2"})
        self.assertTrue(all(row["endpoint"] == "/DHMAPI/" for row in rows))


if __name__ == "__main__":
    unittest.main()
