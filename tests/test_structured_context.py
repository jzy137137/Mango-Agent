import unittest

from mango.dynamic.structured_context import (
    SCHEMA, build_structured_context, classify_startup_line,
)


class TestStructuredContext(unittest.TestCase):
    def test_classify_startup_line(self):
        self.assertEqual(classify_startup_line("/usr/sbin/httpd -h /www &"),
                         "service_critical")
        self.assertEqual(classify_startup_line("insmod wifi.ko"),
                         "hardware")
        self.assertEqual(classify_startup_line("mkdir -p /var/run"),
                         "neutral")
        self.assertEqual(classify_startup_line("# insmod wifi"), "neutral")

    def test_build_context_has_suppression_manifest(self):
        script = (
            "#!/bin/sh\n"
            "insmod wifi.ko\n"
            "/usr/sbin/httpd -h /www &\n"
            "mkdir -p /var/run\n"
        )
        staged = {
            "service_script": "etc/init.d/rcS",
            "facts": {"service_binary": "/usr/sbin/httpd",
                      "service_entrypoints": ["/usr/sbin/httpd -h /www"],
                      "runtime_dirs": ["/var/run"]},
            "briefing": {"elf_arch_hints": ["mips"]},
        }
        ctx = build_structured_context(staged, script)
        self.assertEqual(ctx["schema"], SCHEMA)
        self.assertEqual(ctx["service_script"], "etc/init.d/rcS")
        self.assertEqual(ctx["architecture"], ["mips"])
        self.assertTrue(any("insmod" in x["line"]
                            for x in ctx["suppression_manifest"]))
        self.assertTrue(any("httpd" in x["line"]
                            for x in ctx["service_critical"]))
        self.assertNotIn("mkdir -p /var/run", [x["line"] for x in
                          ctx["service_critical"] + ctx["suppression_manifest"]])

    def test_build_context_with_fact_entrypoints_fallback(self):
        staged = {"service_script": "sbin/rc",
                  "facts": {"service_entrypoints": ["/usr/sbin/httpd -h /www"],
                            "service_binary": "/usr/sbin/httpd"},
                  "briefing": {}}
        ctx = build_structured_context(staged, "")
        self.assertTrue(any("httpd" in x["line"] for x in ctx["service_critical"]))


if __name__ == "__main__":
    unittest.main()
