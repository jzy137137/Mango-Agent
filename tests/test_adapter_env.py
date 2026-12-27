import unittest

from mango.dynamic.adapter_executor import _expand_process_env


class TestAdapterEnv(unittest.TestCase):
    def test_dollar_path_is_expanded(self):
        out = _expand_process_env(
            {"PATH": "$PATH:/etc/ath"}, {"PATH": "/usr/bin:/bin"})
        self.assertEqual(out["PATH"], "/usr/bin:/bin:/etc/ath")

    def test_braced_var_and_missing_var(self):
        out = _expand_process_env(
            {"A": "${HOME}/x", "B": "$MISSING/y"}, {"HOME": "/home/u"})
        self.assertEqual(out["A"], "/home/u/x")
        self.assertEqual(out["B"], "/y")


if __name__ == "__main__":
    unittest.main()
