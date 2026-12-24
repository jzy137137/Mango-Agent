import unittest

from mango.dynamic import m60_scenarios


class TestM60Scenarios(unittest.TestCase):
    def test_mode_harness_constants(self):
        self.assertEqual(len(m60_scenarios.MODE_PATCH_BEFORE), 8)
        self.assertEqual(len(m60_scenarios.MODE_PATCH_AFTER), 8)
        self.assertEqual(m60_scenarios.MODE_PATCH_BEFORE.hex(),
                         "fd7bb9a941d03bd5")
        self.assertEqual(m60_scenarios.MODE_PATCH_AFTER.hex(),
                         "00088052c0035fd6")
        self.assertEqual(m60_scenarios.MODE_PATCH_GUEST, 0x3EE50)

    def test_flupl_restore_filename_has_no_space_or_slash(self):
        value = m60_scenarios.FLUPL_RESTORE_FILENAME
        self.assertIn("touch${IFS}x", value)
        self.assertTrue(value.endswith(".bin"))
        self.assertNotIn(" ", value)
        self.assertNotIn("/", value)

    def test_parse_login_cookie_requires_24_characters(self):
        ok = ("<LoginResult>OK</LoginResult>"
              "<Cookie>ABCDEFGHIJKLMNOPQRSTUVWX</Cookie>")
        self.assertEqual(m60_scenarios.parse_login_cookie(ok),
                         "ABCDEFGHIJKLMNOPQRSTUVWX")
        self.assertEqual(m60_scenarios.parse_login_cookie(
            "<LoginResult>FAIL</LoginResult><Cookie>short</Cookie>"), "")

    def test_without_login_auth_shape(self):
        value = m60_scenarios._without_login_auth("Login", "123")
        digest, timestamp = value.split(" ")
        self.assertEqual(timestamp, "123")
        self.assertEqual(len(digest), 64)
        self.assertEqual(digest, digest.upper())

    def test_two_reviewed_scenarios_are_registered(self):
        self.assertEqual(set(m60_scenarios.SCENARIOS),
                         {"cve-2026-152164", "sub_367A0"})


if __name__ == "__main__":
    unittest.main()
