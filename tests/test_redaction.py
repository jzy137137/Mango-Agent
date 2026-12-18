import unittest

from mango.observation import redaction


class TestRedaction(unittest.TestCase):
    def test_probe_and_sensitive_field_values_are_hidden(self):
        line = "login_pass=MANGO-SECRET password=hunter2 marker=MANGO-SECRET"
        redacted = redaction.line(line, "MANGO-SECRET")
        self.assertNotIn("MANGO-SECRET", redacted)
        self.assertNotIn("hunter2", redacted)
        self.assertIn("〈本次观察标记值〉", redacted)
        self.assertIn("〈值已隐去，", redacted)

    def test_existing_masked_values_are_preserved(self):
        line = "password=*** psk=[redacted] token=abc123"
        redacted = redaction.line(line)
        self.assertIn("password=***", redacted)
        self.assertIn("psk=[redacted]", redacted)
        self.assertNotIn("abc123", redacted)


if __name__ == "__main__":
    unittest.main()
