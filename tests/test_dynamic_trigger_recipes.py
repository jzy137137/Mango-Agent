"""Tests for learned data-driven dynamic trigger recipes."""
import unittest

from mango.dynamic import trigger_recipes


class TestDynamicTriggerRecipes(unittest.TestCase):
    def test_unified_recipes_are_valid_and_cover_learned_handlers(self):
        recipes = trigger_recipes.load_recipes()
        self.assertEqual(trigger_recipes.validate_recipes(recipes), [])
        self.assertEqual(len(recipes), 28)
        for handler in ("soapcgi_main", "genacgi_main", "scandir_main", "ssdpcgi_main",
                        "formGetSysToolDDNS", "sub_41B470", "setup.stopBlinkingNodeLed",
                        "formExpandDlnaFile", "formWifiWpsOOB", "fromAdvSetLanip",
                        "GetParentControlInfo", "setSmartPowerManagement",
                        "formAccept", "stainfo"):
            self.assertTrue(trigger_recipes.recipes_for_handler(recipes, handler))
        ids = {r["id"] for r in recipes}
        self.assertIn("dir816l-206-soap-service-cmd", ids)
        self.assertIn("dir816l-206-gena-callback-cmd", ids)
        self.assertIn("dir816l-206-ssdp-httpst-cmd", ids)
        self.assertIn("tenda-ac18-formgetsystoolddns-pre-request", ids)
        self.assertIn("dlink-r32-action-fpath-self", ids)
        self.assertIn("linksys-ln1400-lua-delaytimer", ids)
        self.assertIn("tenda-ac18-formexpanddlnafile-sprintf", ids)
        self.assertIn("edimax-6478-formaccept-submiturl-ci", ids)

    def test_executable_selection_matches_source_chain_and_wildcard(self):
        recipes = trigger_recipes.load_recipes()
        ddns = trigger_recipes.select_recipe_for_queue(
            recipes, {"function": "formGetSysToolDDNS", "source_param": "adv.ddns1.user",
                      "chain_index": 2})
        self.assertEqual(ddns["id"], "tenda-ac18-formgetsystoolddns-pre-request")
        self.assertTrue(ddns["request"]["executable"])
        oob_bad_chain = trigger_recipes.select_recipe_for_queue(
            recipes, {"function": "formWifiWpsOOB", "source_param": "index",
                      "chain_index": 2})
        self.assertIsNone(oob_bad_chain)
        oob = trigger_recipes.select_recipe_for_queue(
            recipes, {"function": "formWifiWpsOOB", "source_param": "index",
                      "chain_index": 3})
        self.assertEqual(oob["id"], "tenda-ac18-formwifiwpsoob-index-sprintf")
        # Hint-only recipes (no executable request) must not be auto-executed.
        hint_only = trigger_recipes.select_recipe_for_queue(
            recipes, {"function": "soapcgi_main", "source_param": "service",
                      "chain_index": 0})
        self.assertIsNone(hint_only)

    def test_missing_handler_or_evidence_is_rejected(self):
        issues = trigger_recipes.validate_recipes([
            {"id": "x", "cves": ["CVE-X"], "match": {},
             "request": {"method": "GET", "target": "/x"}, "evidence": {}}
        ])
        self.assertTrue(any("match.handler" in issue for issue in issues))
        self.assertTrue(any("evidence.type" in issue for issue in issues))


if __name__ == "__main__":
    unittest.main()
