import shutil
import tempfile
import unittest
from pathlib import Path

from mango.dynamic.runtime_profile_learning import (
    learn_runtime_profile, load_learned_profiles, profile_matches,
    save_learned_profile,
)


class TestRuntimeProfileLearning(unittest.TestCase):
    def test_diff_learns_signature_assets_and_steps(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "bin").mkdir()
            (root / "bin/cfmd").write_text("x", encoding="utf-8")
            (root / "etc_ro").mkdir()
            (root / "etc_ro/rcS").write_text("x", encoding="utf-8")
            (root / "dev").mkdir()
            (root / "dev/nvram").write_text("x", encoding="utf-8")
            before = {"actions": [{"name": "a", "steps": [
                {"kind": "copy_host_file",
                 "args": {"src": "/usr/bin/qemu-arm-static", "dst": "/qemu-arm-static"}}]}]}
            solved = {"name": "solved", "actions": [{"name": "a", "steps": [
                {"kind": "copy_host_file",
                 "args": {"src": "/usr/bin/qemu-arm-static", "dst": "/qemu-arm-static"}},
                {"kind": "copy_tree", "args": {"src": "/etc_ro", "dst": "/etc"}},
                {"kind": "start_process", "args": {"argv": ["/bin/cfmd"]}},
                {"kind": "copy_host_file",
                 "args": {"src": "/host/nvram", "dst": "/dev/nvram"}},
            ]}]}
            p = learn_runtime_profile(before, solved, root)
            self.assertIn("etc_ro", p["signature"])
            self.assertIn("bin/cfmd", p["signature"])
            self.assertIn("dev/nvram", p["signature"])
            self.assertEqual(p["host_assets"][0]["src"], "/host/nvram")
            self.assertTrue(any("copy_tree" in x for x in p["required_steps"]))
            self.assertEqual(p["template_actions"], solved["actions"])
            self.assertTrue(profile_matches(p, root))
            shutil.rmtree(root / "etc_ro")
            self.assertFalse(profile_matches(p, root))

    def test_profile_store_roundtrip_replaces_same_id(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp) / "learned.json"
            p = {"id": "learned-test", "signature": ["etc_ro"],
                 "match_threshold": 0.8}
            save_learned_profile(p, store)
            save_learned_profile(dict(p, signature=["bin/cfmd"]), store)
            loaded = load_learned_profiles(store)
            self.assertEqual(len(loaded), 1)
            self.assertEqual(loaded[0]["signature"], ["bin/cfmd"])


if __name__ == "__main__":
    unittest.main()
