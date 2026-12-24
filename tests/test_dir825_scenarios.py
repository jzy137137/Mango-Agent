import unittest

from mango.dynamic import dir825_scenarios


class TestDir825Scenarios(unittest.TestCase):
    def test_reviewed_scenarios_cover_known_cves(self):
        cves = {spec["cve"] for spec in dir825_scenarios.SCENARIOS.values()}
        self.assertEqual(cves, {
            "CVE-2025-7206", "CVE-2025-10666",
            "CVE-2025-8949", "CVE-2020-10213",
            "CVE-2019-9122", "CVE-2020-10214", "CVE-2020-10215",
            "CVE-2020-10216", "CVE-2019-9126", "CVE-2019-9123",
            "CVE-2021-29296", "CVE-2024-57595"})
        self.assertEqual(len(dir825_scenarios.SCENARIOS), 12)
        self.assertEqual(len(dir825_scenarios.SWITCH_PATTERN), 255)
        self.assertEqual(len(dir825_scenarios.AUTH_KEY_VALUE), 17)
        self.assertEqual(dir825_scenarios.AUTH_KEY_ADDRESS, 0x100875E0)

    def test_scenario_pass_conditions(self):
        self.assertTrue(dir825_scenarios._pass(
            "cve-2025-10666", {"status": "crash"}))
        self.assertFalse(dir825_scenarios._pass(
            "cve-2025-10666", {"status": "no-crash"}))
        self.assertTrue(dir825_scenarios._pass(
            "cve-2020-10213", {"marker_hit": True}))
        self.assertFalse(dir825_scenarios._pass(
            "cve-2020-10213", {"marker_hit": False}))
        self.assertTrue(dir825_scenarios._pass(
            "cve-2024-57595", {"artifact_hit": True}))
        self.assertTrue(dir825_scenarios._pass(
            "cve-2019-9126", {"pin_disclosed": True}))
        self.assertTrue(dir825_scenarios._pass(
            "cve-2019-9123", {"login_success": True}))

    def test_switch_language_scenario_is_two_step(self):
        self.assertTrue(dir825_scenarios.SCENARIOS["cve-2025-7206"]["auth"] is False)
        self.assertTrue(dir825_scenarios.SCENARIOS["cve-2025-8949"]["auth"] is True)
        self.assertEqual(
            dir825_scenarios.SCENARIOS["cve-2019-9123"]["auth_user"], "user")


if __name__ == "__main__":
    unittest.main()
