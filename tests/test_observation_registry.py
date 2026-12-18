import tempfile
import unittest
from pathlib import Path

from mango.observation import observation_registry
from mango.observation import support_profiles


class TestObservationRegistry(unittest.TestCase):
    DIR615_SHA = "2bc18062ab4555d2523c66f32237eed302655a6ebb7273051bf992e3065ec519"
    DIR816_SHA = "8dc8fbaf8812afdb87af9ee482b9312be04eb56c759a1d5fd93708f468210ece"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.profiles = support_profiles.load_profiles()
        self.observations = observation_registry.load_observations()

    def tearDown(self):
        self.tmp.cleanup()

    def test_registered_observations_include_dirl615_and_dir816(self):
        ids = {item.get("id") for item in self.observations}
        self.assertIn("obs-dir615c2-login", ids)
        self.assertIn("obs-dir816la1-resource", ids)

    def test_variant_profile_is_selected_from_observation_sha(self):
        targets = observation_registry.resolve_targets(
            self.root, self.profiles, sha256=self.DIR615_SHA,
            observations=self.observations)
        self.assertEqual(len(targets), 1)
        self.assertEqual(targets[0]["profile"], "dir615c2-login")
        self.assertTrue(self.profiles["dir615c2-login"].get("variant"))
        ids = [item.get("id") for item in targets[0]["observations"]]
        self.assertIn("obs-dir615c2-login", ids)
        self.assertEqual(
            observation_registry.resolve_profile(
                self.root, self.profiles, sha256=self.DIR615_SHA,
                observations=self.observations),
            "dir615c2-login")

    def test_resource_observation_selects_dir816_profile(self):
        targets = observation_registry.resolve_targets(
            self.root, self.profiles, sha256=self.DIR816_SHA,
            observations=self.observations)
        self.assertEqual(len(targets), 1)
        self.assertEqual(targets[0]["profile"], "dir816la1")
        self.assertIn("obs-dir816la1-resource",
                      [item.get("id") for item in targets[0]["observations"]])

    def test_unknown_sha_selects_nothing(self):
        self.assertEqual(observation_registry.resolve_targets(
            self.root, self.profiles, sha256="0" * 64,
            observations=self.observations), [])
        self.assertIsNone(observation_registry.resolve_profile(
            self.root, self.profiles, sha256="0" * 64,
            observations=self.observations))

    def test_multiple_profiles_are_not_silently_collapsed(self):
        profiles = {
            "a": {"name": "a", "firmware": {"elf_sha256": "1" * 64}},
            "b": {"name": "b", "firmware": {"elf_sha256": "1" * 64}},
        }
        observations = [
            {"id": "obs-a", "profile": "a", "sha256": "1" * 64},
            {"id": "obs-b", "profile": "b", "sha256": "1" * 64},
        ]
        self.assertEqual(len(observation_registry.resolve_targets(
            self.root, profiles, sha256="1" * 64,
            observations=observations)), 2)
        self.assertIsNone(observation_registry.resolve_profile(
            self.root, profiles, sha256="1" * 64,
            observations=observations))


if __name__ == "__main__":
    unittest.main()
