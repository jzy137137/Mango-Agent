import unittest

from mango.dynamic.structured_context import (
    SCHEMA, build_structured_context, classify_startup_line,
)
from mango.dynamic.repair_loop import build_repair_messages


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

    def test_env_export_is_not_hardware(self):
        self.assertEqual(classify_startup_line("export PATH=$PATH:/etc/ath"),
                         "neutral")
        self.assertEqual(classify_startup_line("PATH=/sbin:/bin"), "neutral")

    def test_minimal_startup_plan_suppresses_hardware_and_keeps_boot_lines(self):
        script = (
            "#!/bin/sh\n"
            "export PATH=$PATH:/etc/ath\n"
            "mkdir -p /var/run\n"
            "insmod wifi.ko\n"
            "/usr/sbin/httpd -h /www &\n"
            "# comment\n"
        )
        staged = {"service_script": "etc/init.d/rcS",
                  "facts": {"service_binary": "/usr/sbin/httpd"},
                  "briefing": {}}
        ctx = build_structured_context(staged, script)
        plan = ctx["minimal_startup_plan"]
        self.assertEqual(plan["schema"], "mango-startup-plan/1")
        self.assertEqual(plan["script"], ctx["minimal_startup_script"])
        self.assertIn("httpd", plan["script"])
        self.assertIn("mkdir -p /var/run", plan["script"])
        self.assertIn("export PATH", plan["script"])
        self.assertNotIn("insmod", plan["script"])
        self.assertEqual(plan["suppressed_lines"], 1)
        self.assertTrue(any("insmod" in x["line"]
                            for x in plan["suppression_manifest"]))
        self.assertFalse(plan["execute"])

    def test_repair_prompt_consumes_startup_plan(self):
        ctx = build_structured_context(
            {"service_script": "rcS", "facts": {}, "briefing": {}},
            "insmod x.ko\n/usr/sbin/httpd &\n")
        messages = build_repair_messages(
            {"facts": {}, "structured_context": ctx},
            {"actions": []}, {"status": "step_failed"})
        self.assertIn("STARTUP PLAN", messages[0]["content"])
        self.assertIn("startup_plan", messages[1]["content"])
        self.assertIn("minimal_startup_script", messages[1]["content"])


if __name__ == "__main__":
    unittest.main()
