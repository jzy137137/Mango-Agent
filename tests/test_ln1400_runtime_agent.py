import tempfile
import unittest
from pathlib import Path

from mango.dynamic.ln1400_runtime_agent import LN1400AgentAdapter


class TestLN1400AgentAdapter(unittest.TestCase):
    def test_action_catalog_has_unique_expected_names(self):
        with tempfile.TemporaryDirectory() as tmp:
            adapter = LN1400AgentAdapter(tmp)
            actions = adapter.actions()
            self.assertEqual({a.name for a in actions}, {
                "install_qemu", "link_jnap_libs", "create_runtime_dirs",
                "init_syscfg", "set_admin_user", "set_admin_password", "unlock_admin",
                "start_syseventd", "start_lighttpd",
            })
            self.assertEqual(len(actions), len({a.name for a in actions}))

    def test_initial_probe_flags_missing_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            adapter = LN1400AgentAdapter(tmp, port=59999)
            state = adapter.probe()
            self.assertTrue(state["done"] is False)
            self.assertFalse(state["qemu_arm_inside"])
            self.assertFalse(state["tr069_jnap_libs"])
            self.assertFalse(state["runtime_dirs"])
            self.assertFalse(state["syscfg_initialized"])

    def test_create_runtime_dirs_writes_minimal_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            adapter = LN1400AgentAdapter(tmp)
            result = adapter.create_runtime_dirs()
            self.assertTrue(result["ok"])
            root = Path(tmp)
            self.assertTrue((root / "tmp/var/config/ipa").is_dir())
            self.assertTrue((root / "tmp/ipa").is_dir())
            self.assertIn('JNAP_CGI_MODULES_PATH', (root / "tmp/ln1400_min.conf").read_text())


if __name__ == "__main__":
    unittest.main()
