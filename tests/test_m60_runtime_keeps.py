import struct
import unittest

from mango.dynamic import m60_runtime_keeps as keeps
from mango.dynamic import m60_scenarios


class TestM60RuntimeKeeps(unittest.TestCase):
    def test_topology_shape_nests_bh_fields(self):
        payload = keeps.topology_payload(al_mac="ALMAC_TEST_AA")
        entry = payload["topology information"][0]
        self.assertEqual(entry["AL MAC"], "ALMAC_TEST_AA")
        bh = entry["BH Info"][0]
        self.assertIn("connected iface addr", bh)
        self.assertIn("Backhaul Medium Type", bh)
        self.assertNotIn("Backhaul Medium Type", entry)

    def test_mode_patch_bytes_match_default_64_and_small_values(self):
        self.assertEqual(keeps.mode_patch_bytes(64).hex(),
                         m60_scenarios.MODE_PATCH_AFTER.hex())
        self.assertEqual(len(keeps.mode_patch_bytes(1)), 8)
        self.assertEqual(keeps.mode_patch_bytes(2)[:4], bytes.fromhex("40008052"))
        self.assertEqual(keeps.mode_patch_bytes(512)[:4], bytes.fromhex("00408052"))

    def test_csman_records_are_valid_tlv(self):
        blob = keeps.csman_records_blob()
        self.assertEqual(len(blob) % 1, 0)
        key, length = struct.unpack_from("<IH", blob, 0)
        self.assertEqual(key, 0x80C90001)
        self.assertEqual(length, 33)
        self.assertEqual(blob[6:6 + length].split(b"\0", 1)[0],
                         b"AA:BB:CC:DD:EE:FF")
        # every record must be parseable
        at = 0
        seen = 0
        while at < len(blob):
            _key, length = struct.unpack_from("<IH", blob, at)
            at += 6 + length
            seen += 1
        self.assertEqual(at, len(blob))
        self.assertEqual(seen, 4)

    def test_append_reset_dat_updates_both_sizes_and_inserts_records(self):
        body = b"\x01\x00\x00\x00\x04\x00\x00\x00\x00\x00"
        old_size = 16 + len(body) + 4 - 16
        self.assertIn(0xE45F5343, keeps.CSMAN_MAGICS)  # 1.20.B02
        self.assertIn(0xB1CF5343, keeps.CSMAN_MAGICS)  # 1.12.B01
        for magic in keeps.CSMAN_MAGICS:
            header = (struct.pack("<I", magic)
                      + struct.pack("<I", old_size) + struct.pack("<I", 0)
                      + struct.pack("<I", old_size))
            original = header + body + b"\0" * 4
            out = keeps.append_reset_dat_records(original)
            self.assertEqual(len(out),
                             len(original) + len(keeps.csman_records_blob()))
            self.assertEqual(struct.unpack_from("<I", out, 4)[0],
                             old_size + len(keeps.csman_records_blob()))
            self.assertEqual(struct.unpack_from("<I", out, 12)[0],
                             struct.unpack_from("<I", out, 4)[0])
            self.assertEqual(out[-4:], b"\0" * 4)

    def test_m60_harness_session_accepts_pre_start(self):
        session = m60_scenarios.M60HarnessSession("unused-rootfs",
                                                  pre_start=lambda _: None)
        self.assertIsNotNone(session.pre_start)

    def test_version_profiles_have_distinct_mode_offsets(self):
        a = keeps.PROFILES["1.20.B02"]
        b = keeps.PROFILES["1.12.B01"]
        self.assertNotEqual(a["httpd_sha256"], b["httpd_sha256"])
        self.assertNotEqual(a["mode_patch_guest"], b["mode_patch_guest"])
        self.assertEqual(keeps.DEFAULT_PROFILE["name"], a["name"])

    def test_mqtt_connect_packet_has_credentials(self):
        pkt = keeps.mqtt_connect_packet("x", "admin", "admin")
        self.assertEqual(pkt[0], 0x10)
        self.assertIn(b"MQTT", pkt)
        self.assertIn(b"admin", pkt)
        self.assertEqual(pkt[1], len(pkt) - 2)
        anon = keeps.mqtt_connect_packet("x")
        self.assertNotIn(b"admin", anon)

    def test_cve_scenarios_registered(self):
        self.assertIn("cve-2026-7554", keeps.SCENARIOS)
        self.assertIn("cve-2026-125086", keeps.SCENARIOS)
        self.assertTrue(keeps.SCENARIOS["cve-2026-125086"].get("standalone"))


if __name__ == "__main__":
    unittest.main()
