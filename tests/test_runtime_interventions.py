import unittest

from mango.dynamic.adapter_executor import AdapterExecutor
from mango.dynamic.runtime_interventions import (
    ALLOWED_STEP_KINDS, by_roadblock, coverage_summary, get_intervention,
    load_interventions, prompt_digest, validate_interventions,
)


class TestRuntimeInterventions(unittest.TestCase):
    def test_catalog_validates(self):
        self.assertEqual(validate_interventions(), [])

    def test_all_declared_step_kinds_exist_on_adapter_executor(self):
        actual = {name[len("step_"):] for name in dir(AdapterExecutor)
                  if name.startswith("step_")}
        self.assertTrue(ALLOWED_STEP_KINDS <= actual,
                        f"missing in executor: {ALLOWED_STEP_KINDS - actual}")
        for item in load_interventions():
            for kind in item.get("step_kinds") or []:
                self.assertIn(kind, actual)

    def test_known_greenhouse_entries(self):
        d = by_roadblock("missing_directory")
        self.assertEqual(d["id"], "GH-01-missing-directory")
        self.assertEqual(d["mode"], "fulfill")
        self.assertIn("mkdir", d["step_kinds"])
        self.assertEqual(get_intervention("GH-07-missing-cert")["support"], "full")
        self.assertEqual(by_roadblock("missing_network_interface")["support"], "full")

    def test_coverage_summary(self):
        s = coverage_summary()
        self.assertEqual(s["total"], len(load_interventions()))
        self.assertEqual(sum(s["support"].values()), s["total"])
        self.assertEqual(sum(s["mode"].values()), s["total"])
        self.assertGreater(s["support"]["full"], 0)
        self.assertGreater(s["support"]["gap"], 0)

    def test_prompt_digest(self):
        text = prompt_digest()
        self.assertIn("missing_directory|fulfill|mkdir|full", text)
        self.assertIn("wrong_working_directory|fulfill|start_process|full", text)

    def test_prompt_digest_can_exclude_gaps(self):
        text = prompt_digest(include_gaps=False)
        self.assertIn("wrong_working_directory|fulfill|start_process|full", text)
        self.assertNotIn("dev_proc_path_assumption", text)
        self.assertNotIn("fullsystem_derived_runtime_config", text)
        self.assertNotIn("|gap", text)

    def test_validate_rejects_unknown_step_kind(self):
        bad = [{"id": "x", "roadblock": "r", "description": "d",
                "greenhouse_source": "s", "mode": "fulfill",
                "step_kinds": ["not_a_step"], "support": "gap"}]
        errs = validate_interventions(bad)
        self.assertTrue(any("unknown step kind" in e for e in errs))


if __name__ == "__main__":
    unittest.main()
