import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from mango.observation import support_profiles


class TestSupportProfiles(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.profiles_dir = self.base / "profiles"
        self.profiles_dir.mkdir()
        self.binary = self.base / "httpd"
        self.binary.write_bytes(b"registered-binary")
        self.sha = hashlib.sha256(self.binary.read_bytes()).hexdigest()

    def tearDown(self):
        self.tmp.cleanup()

    def write_profile(self, name, sha, **extra):
        profile = {
            "schema": 1, "name": name, "version": 1, "display": name,
            "firmware": {"binary": "bin/httpd", "elf_sha256": sha},
            "service": {"binary": "bin/httpd"},
        }
        profile.update(extra)
        (self.profiles_dir / f"{name}.json").write_text(
            json.dumps(profile), encoding="utf-8")
        return profile

    def test_load_and_match_by_name_or_auto(self):
        profile = self.write_profile("test-device", self.sha)
        loaded = support_profiles.load_profiles(self.profiles_dir)
        self.assertIn("test-device", loaded)
        matched, reason = support_profiles.match_profile(
            self.base, name="test-device", binary=self.binary, profiles=loaded)
        self.assertEqual(reason, "")
        self.assertEqual(matched["name"], "test-device")
        matched, reason = support_profiles.match_profile(
            self.base, name=None, binary=self.binary, profiles=loaded)
        self.assertEqual(reason, "")
        self.assertEqual(matched["name"], "test-device")
        self.assertEqual(support_profiles.profile_digest(profile),
                         support_profiles.profile_digest(dict(profile)))

    def test_mismatch_and_missing_profile_are_explained(self):
        self.write_profile("wrong", "0" * 64)
        loaded = support_profiles.load_profiles(self.profiles_dir)
        matched, reason = support_profiles.match_profile(
            self.base, name="wrong", binary=self.binary, profiles=loaded)
        self.assertIsNone(matched)
        self.assertIn("不匹配", reason)
        matched, reason = support_profiles.match_profile(
            self.base, name="missing", binary=self.binary, profiles=loaded)
        self.assertIsNone(matched)
        self.assertIn("没有名为", reason)

    def test_ac15_profile_and_offline_assets_exist(self):
        profiles = support_profiles.load_profiles()
        profile = profiles.get("ac15-httpd")
        self.assertIsNotNone(profile)
        self.assertEqual(
            profile["firmware"]["elf_sha256"],
            "e9d1b92527c57f24d141fa10a7377237de66a9c4f9c1b83223adfa8f1f1db11d")
        profile_dir = Path(profile["_path"]).parent
        setup = profile_dir / profile["offline_setup"]
        self.assertTrue(setup.is_file())
        for asset in profile["offline_assets"]:
            self.assertTrue((profile_dir / asset["src"]).is_file(),
                            asset["src"])


if __name__ == "__main__":
    unittest.main()
