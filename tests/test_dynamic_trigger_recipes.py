"""Tests for learned data-driven dynamic trigger recipes."""
import unittest

from mango.dynamic import trigger_recipes


class TestDynamicTriggerRecipes(unittest.TestCase):
    def test_dir816l_recipes_are_valid_and_cover_learned_handlers(self):
        recipes = trigger_recipes.load_recipes()
        self.assertEqual(trigger_recipes.validate_recipes(recipes), [])
        self.assertEqual(len(recipes), 6)
        for handler in ("soapcgi_main", "genacgi_main", "scandir_main", "ssdpcgi_main"):
            self.assertTrue(trigger_recipes.recipes_for_handler(recipes, handler))
        ids = {r["id"] for r in recipes}
        self.assertIn("dir816l-206-soap-service-cmd", ids)
        self.assertIn("dir816l-206-gena-callback-cmd", ids)
        self.assertIn("dir816l-206-ssdp-httpst-cmd", ids)

    def test_missing_handler_or_evidence_is_rejected(self):
        issues = trigger_recipes.validate_recipes([
            {"id": "x", "cves": ["CVE-X"], "match": {},
             "request": {"method": "GET", "target": "/x"}, "evidence": {}}
        ])
        self.assertTrue(any("match.handler" in issue for issue in issues))
        self.assertTrue(any("evidence.type" in issue for issue in issues))


if __name__ == "__main__":
    unittest.main()
