import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from mango.dynamic.repair_loop import (
    AutoRepairLoop, apply_acceptance_redirect_fallback,
    apply_httpd_start_args_fallback, apply_login_request_fallback,
    apply_probe_critical_steps, apply_runtime_asset_steps,
    build_repair_messages, failure_signature, login_request_issue,
    probe_adoption_gaps,
)


def _probe_rootfs(tmp):
    root = Path(tmp) / "root"
    (root / "bin").mkdir(parents=True)
    (root / "lib").mkdir()
    (root / "etc/init.d").mkdir(parents=True)
    (root / "bin/cfmd").write_bytes(b"cfmd\x00/var/cfm_socket\x00")
    (root / "bin/httpd").write_bytes(b"httpd\x00killall -9 cfmd\x00")
    (root / "lib/libnvram_shim.so").write_bytes(b"shim")
    (root / "etc/init.d/rcS").write_text(
        "#!/bin/sh\ncfmd &\n", encoding="utf-8")
    return root


class TestAutoRepairLoop(unittest.TestCase):
    def test_repair_until_formal_acceptance(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            root.mkdir()
            (root / "tmp").mkdir()
            initial = {"name": "bad", "goal": "g",
                       "probe": [{"name": "p"}],
                       "actions": [{"name": "noop", "steps": []}],
                       "acceptance": [{"kind": "file_exists", "path": "/tmp/ok"}]}
            repaired = {"name": "good", "goal": "g",
                        "probe": [{"name": "p"}],
                        "actions": [{"name": "write", "steps": [
                            {"kind": "write_text",
                             "args": {"path": "/tmp/ok", "text": "yes"}}]}],
                        "acceptance": [{"kind": "file_exists", "path": "/tmp/ok"}]}
            seen = []

            def chat(config, messages, max_tokens=None):
                seen.append(messages)
                return json.dumps(repaired)

            loop = AutoRepairLoop(root, {"facts": {}, "briefing": {}},
                                  initial, chat, max_rounds=2, max_tokens=100)
            result = loop.run()
            self.assertEqual(result["status"], "accepted")
            self.assertEqual(result["rounds"], 2)
            self.assertTrue((root / "tmp/ok").is_file())
            self.assertEqual(len(seen), 1)
            self.assertIn("previous_adapter", seen[0][1]["content"])

    def test_repair_prompt_contains_failure_and_acceptance_requirement(self):
        msgs = build_repair_messages(
            {"facts": {"x": 1}, "briefing": {}},
            {"name": "a"}, {"status": "step_failed", "history": []})
        self.assertIn("REPAIR MODE", msgs[0]["content"])
        self.assertIn("previous_adapter", msgs[1]["content"])

    def test_failure_signature_is_stable_for_same_failure(self):
        r1 = {"status": "step_failed", "failed_action": "start",
              "history": [{"step": {"kind": "wait_port"},
                           "result": {"ok": False, "error": "port timed out"}}]}
        r2 = json.loads(json.dumps(r1))
        self.assertEqual(failure_signature(r1), failure_signature(r2))
        r3 = json.loads(json.dumps(r1))
        r3["history"][0]["result"]["error"] = "connection refused"
        self.assertNotEqual(failure_signature(r1), failure_signature(r3))

    def test_prompt_contains_greenhouse_digest_and_previous_repairs(self):
        msgs = build_repair_messages(
            {"facts": {}, "briefing": {}}, {"name": "a"},
            {"status": "step_failed", "history": []},
            previous_repairs=[{"round": 1, "failure_signature": "sig-1"}],
            signature_repeated=True)
        self.assertIn("GREENHOUSE-DERIVED", msgs[0]["content"])
        user = json.loads(msgs[1]["content"])
        self.assertEqual(user["previous_repairs"][0]["failure_signature"], "sig-1")
        self.assertTrue(user["signature_repeated"])
        self.assertIn("failure_signature", user)

    def test_repair_history_records_repeated_signature(self):
        fail = {"status": "step_failed", "failed_action": "start",
                "history": [{"step": {"kind": "wait_port"},
                             "result": {"ok": False, "error": "port timed out"}}]}
        fixed = {"name": "good", "goal": "g", "probe": [{"name": "p"}],
                 "actions": [{"name": "a", "steps": []}]}
        loop = AutoRepairLoop(
            Path("/tmp/not-created"), {"facts": {}, "briefing": {}},
            {"name": "bad", "goal": "g", "probe": [{"name": "p"}],
             "actions": [{"name": "a", "steps": []}]},
            lambda *a, **k: json.dumps(fixed), max_rounds=2,
            attempt_fn=lambda adapter: json.loads(json.dumps(fail)))
        res = loop.run()
        self.assertEqual(res["status"], "budget_exhausted")
        self.assertEqual(len(res["repair_history"]), 2)
        self.assertTrue(res["repair_history"][1]["repeated"])
        self.assertTrue(res["trace"][1]["repeated_signature"])

    def test_repair_messages_include_failure_driven_runtime_probe(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = _probe_rootfs(tmp)
            result = {"status": "step_failed", "history": [
                {"step": {"kind": "start_process",
                          "args": {"argv": ["/bin/httpd"]}},
                 "result": {"ok": False, "stderr": (
                     "qemu-mips-static: /bin/httpd: Invalid ELF image for "
                     "this architecture\n")}}]}
            msgs = build_repair_messages(
                {"facts": {}, "briefing": {},
                 "service_script": "etc/init.d/rcS"},
                {"name": "a"}, result, rootfs=str(root))
        self.assertIn("RUNTIME PROBE", msgs[0]["content"])
        user = json.loads(msgs[1]["content"])
        probe = user["runtime_probe"]
        self.assertEqual(probe["status"], "profile_proposed")
        self.assertIn("qemu_arch_mismatch",
                      probe["trigger"]["fault_types"])
        self.assertTrue(probe["probe_steps"])

    def test_no_runtime_probe_when_failure_has_no_blockers(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = _probe_rootfs(tmp)
            msgs = build_repair_messages(
                {"facts": {}, "briefing": {}}, {"name": "a"},
                {"status": "acceptance_missing", "history": []},
                rootfs=str(root))
        user = json.loads(msgs[1]["content"])
        self.assertNotIn("runtime_probe", user)

    def test_auto_repair_loop_records_runtime_probe_in_trace(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = _probe_rootfs(tmp)
            fail = {"status": "step_failed", "history": [
                {"step": {"kind": "start_process",
                          "args": {"argv": ["/bin/httpd"]}},
                 "result": {"ok": False, "stderr": (
                     "qemu-mips-static: /bin/httpd: Invalid ELF image for "
                     "this architecture\n")}}]}
            loop = AutoRepairLoop(
                Path(tmp) / "remote-rootfs", {"facts": {}, "briefing": {},
                                              "service_script": "etc/init.d/rcS"},
                {"name": "bad", "actions": []},
                lambda *a, **k: "{}", max_rounds=1,
                attempt_fn=lambda adapter: json.loads(json.dumps(fail)),
                probe_rootfs=root)
            result = loop.run()
        self.assertEqual(result["status"], "budget_exhausted")
        probe = result["trace"][0]["runtime_probe"]
        self.assertEqual(probe["status"], "profile_proposed")
        self.assertTrue(probe["missing_critical_steps"])
        self.assertGreater(result["repair_history"][0]
                           ["runtime_probe"]["step_count"], 0)
        self.assertGreater(result["repair_history"][0]
                           ["runtime_probe"]["missing_critical"], 0)

    def test_apply_probe_critical_steps_inserts_before_and_after_start(self):
        adapter = {"name": "a", "actions": [
            {"name": "prepare", "steps": [{"kind": "mkdir", "args": {}}]},
            {"name": "start", "steps": [
                {"kind": "start_process", "args": {"argv": ["/bin/httpd"]}}]},
            {"name": "auth", "steps": [{"kind": "http_request", "args": {}}]},
        ]}
        steps = [
            {"kind": "write_text", "args": {"path": "/dev/mtd3", "text": ""}},
            {"kind": "start_process", "args": {"argv": ["/usr/sbin/csmanuds"]}},
            {"kind": "wait_path", "args": {"path": "/tmp/csman/s"}},
            {"kind": "ensure_dummy_interface",
             "args": {"name": "br0", "cidr": "192.168.123.254/24"}},
            {"kind": "wait_port", "args": {"port": 80,
                                            "host": "192.168.123.254"}},
        ]
        new, meta = apply_probe_critical_steps(adapter, steps)
        self.assertEqual(
            [a["name"] for a in new["actions"]],
            ["prepare", "probe_critical_steps", "start",
             "probe_wait_for_http", "auth"])
        self.assertEqual(meta["applied"], 5)
        self.assertEqual(meta["before_main_start"], 4)
        self.assertEqual(meta["after_main_start"], 1)
        self.assertEqual(meta["main_action"], "start")
        self.assertEqual([s["kind"] for s in new["actions"][1]["steps"]],
                         ["write_text", "start_process", "wait_path",
                          "ensure_dummy_interface"])
        self.assertEqual(new["actions"][3]["steps"][0]["kind"], "wait_port")

    def test_noop_repair_applies_deterministic_probe_critical_steps(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = _probe_rootfs(tmp)
            initial = {
                "name": "bad", "goal": "g", "probe": [{"name": "p"}],
                "actions": [{"name": "start", "steps": [
                    {"kind": "start_process",
                     "args": {"argv": ["/bin/httpd"]}}]}],
            }
            fail = {"status": "step_failed", "history": [
                {"step": {"kind": "start_process",
                          "args": {"argv": ["/bin/httpd"]}},
                 "result": {"ok": False, "stderr": (
                     "qemu-mips-static: /bin/httpd: Invalid ELF image for "
                     "this architecture\n")}}]}
            seen = []

            def attempt(adapter):
                seen.append(json.loads(json.dumps(adapter)))
                if len(seen) == 1:
                    return json.loads(json.dumps(fail))
                return {"status": "accepted"}

            loop = AutoRepairLoop(
                Path(tmp) / "remote-rootfs",
                {"facts": {}, "briefing": {},
                 "service_script": "etc/init.d/rcS"},
                initial, lambda *a, **k: json.dumps(initial),
                max_rounds=3, attempt_fn=attempt, probe_rootfs=root)
            result = loop.run()
        self.assertEqual(result["status"], "accepted")
        self.assertEqual(result["rounds"], 2)
        self.assertEqual(len(seen), 2)
        self.assertTrue(any(action.get("name") == "probe_critical_steps"
                            for action in seen[1]["actions"]))
        self.assertGreater(
            result["repair_history"][0]["probe_fallback"]["applied"], 0)

    def test_redirect_fallback_adds_observed_login_target(self):
        adapter = {"name": "a", "actions": [
            {"name": "start", "steps": [
                {"kind": "start_process", "args": {"argv": ["/bin/httpd"]}}]},
            {"name": "auth", "steps": [
                {"kind": "http_request", "args": {
                    "method": "POST", "path": "/login.cgi", "host": "192.168.0.1",
                    "port": 80, "headers": {}, "body": "login_name=x"}},
                {"kind": "http_request", "args": {
                    "method": "GET", "path": "/", "host": "192.168.0.1",
                    "port": 80, "headers": {}, "body": ""}},
            ]},
        ]}
        result = {"status": "acceptance_failed", "history": [
            {"action": "auth", "step": {"kind": "http_request", "args": {
             "method": "POST", "path": "/login.cgi", "host": "192.168.0.1",
             "port": 80}},
             "result": {"body": "<script>document.location.href = "
                                "'http://192.168.0.1/index.asp';</script>"}},
            {"action": "auth", "step": {"kind": "http_request", "args": {
             "method": "GET", "path": "/", "host": "192.168.0.1", "port": 80}},
             "result": {"body": "<title>LOGIN</title>"}},
        ]}
        new, meta = apply_acceptance_redirect_fallback(adapter, result)
        self.assertEqual(meta["applied"], 1)
        self.assertEqual(meta["path"], "/index.asp")
        self.assertEqual(new["actions"][-1]["steps"][0]["kind"], "http_request")
        self.assertEqual(new["actions"][-1]["steps"][0]["args"]["path"],
                         "/index.asp")
        again, meta2 = apply_acceptance_redirect_fallback(new, result)
        self.assertEqual(meta2["applied"], 0)
        self.assertEqual(again["actions"], new["actions"])

    def test_noop_repair_follows_observed_login_redirect(self):
        initial = {
            "name": "bad", "goal": "g", "probe": [{"name": "p"}],
            "actions": [
                {"name": "start", "steps": [
                    {"kind": "start_process", "args": {"argv": ["/bin/httpd"]}}]},
                {"name": "auth", "steps": [
                    {"kind": "http_request", "args": {
                        "method": "POST", "path": "/login.cgi",
                        "host": "192.168.0.1", "port": 80, "headers": {},
                        "body": "login_name=x"}},
                    {"kind": "http_request", "args": {
                        "method": "GET", "path": "/", "host": "192.168.0.1",
                        "port": 80, "headers": {}, "body": ""}},
                ]},
            ],
        }
        fail = {"status": "acceptance_failed", "history": [
            {"action": "auth", "step": {"kind": "http_request", "args": {
             "method": "POST", "path": "/login.cgi", "host": "192.168.0.1",
             "port": 80}},
             "result": {"body": "<script>document.location.href = "
                                "'http://192.168.0.1/index.asp';</script>"}},
            {"action": "auth", "step": {"kind": "http_request", "args": {
             "method": "GET", "path": "/", "host": "192.168.0.1", "port": 80}},
             "result": {"body": "<title>LOGIN</title>"}},
        ]}
        seen = []

        def attempt(adapter):
            seen.append(json.loads(json.dumps(adapter)))
            if len(seen) == 1:
                return json.loads(json.dumps(fail))
            return {"status": "accepted"}

        loop = AutoRepairLoop(
            Path("/tmp/not-created"), {"facts": {}, "briefing": {}},
            initial, lambda *a, **k: json.dumps(initial), max_rounds=3,
            attempt_fn=attempt)
        result = loop.run()
        self.assertEqual(result["status"], "accepted")
        self.assertEqual(result["rounds"], 2)
        self.assertEqual(seen[1]["actions"][-1]["name"],
                         "probe_follow_login_redirect")
        self.assertEqual(
            result["repair_history"][0]["redirect_fallback"]["path"],
            "/index.asp")

    def test_empty_login_post_uses_observed_js_request(self):
        hint = {
            "path": "www/js/login.js", "endpoint": "/login/Auth",
            "method": "POST",
            "fields": [
                {"name": "username", "selector": "#username",
                 "transform": "", "default": "admin"},
                {"name": "password", "selector": "#login-password",
                 "transform": "md5", "default": "admin"},
            ],
            "credentials": {"username": "admin", "password": "admin"},
        }
        staged = {"briefing": {"login_request_hints": [hint]}}
        adapter = {"name": "bad", "actions": [{
            "name": "reach_authenticated_request", "steps": [
                {"kind": "http_request", "args": {
                    "method": "GET", "path": "/login.html",
                    "host": "192.168.0.1", "port": 80,
                    "headers": {}, "body": ""}},
                {"kind": "http_request", "args": {
                    "method": "POST", "path": "/login.html",
                    "host": "192.168.0.1", "port": 80,
                    "headers": {"Content-Type": "application/x-www-form-urlencoded"},
                    "body": ""}},
            ],
        }]}
        issue = login_request_issue(adapter, staged)
        self.assertIn("POST /login/Auth", issue)
        new, meta = apply_login_request_fallback(
            adapter, {"status": "preflight_failed"}, staged)
        self.assertEqual(meta["strategy"], "js_request")
        steps = new["actions"][0]["steps"]
        self.assertEqual(steps[1]["args"]["path"], "/login/Auth")
        self.assertEqual(steps[1]["args"]["method"], "POST")
        self.assertIn("password=21232f297a57a5a743894a0e4a801fc3",
                      steps[1]["args"]["body"])
        self.assertEqual(steps[2]["args"]["method"], "GET")
        self.assertEqual(steps[2]["args"]["path"], "/")
        again, meta2 = apply_login_request_fallback(
            new, {"status": "preflight_failed"}, staged)
        self.assertEqual(meta2["applied"], 0)
        self.assertEqual(again["actions"], new["actions"])

    def test_basic_auth_fallback_uses_page_defaults_when_no_form_values(self):
        hint = {
            "path": "www/js/login.js", "endpoint": "/login/Auth",
            "method": "POST", "fields": [],
            "credentials": {"username": "admin", "password": "admin"},
        }
        staged = {"briefing": {"login_request_hints": [hint]}}
        adapter = {"name": "bad", "actions": [{
            "name": "reach_authenticated_request", "steps": [
                {"kind": "http_request", "args": {
                    "method": "POST", "path": "/login.html",
                    "host": "192.168.0.1", "port": 80,
                    "headers": {}, "body": ""}},
            ],
        }]}
        new, meta = apply_login_request_fallback(
            adapter, {"status": "step_failed"}, staged)
        self.assertEqual(meta["strategy"], "basic_auth")
        args = new["actions"][0]["steps"][0]["args"]
        self.assertEqual(args["method"], "GET")
        self.assertEqual(args["path"], "/")
        self.assertEqual(args["auth"], {
            "type": "basic", "username": "admin", "password": "admin",
        })

    def test_noop_repair_applies_js_login_fallback_after_guard(self):
        hint = {
            "path": "www/js/login.js", "endpoint": "/login/Auth",
            "method": "POST",
            "fields": [
                {"name": "username", "selector": "#username",
                 "transform": "", "default": "admin"},
                {"name": "password", "selector": "#login-password",
                 "transform": "md5", "default": "admin"},
            ],
            "credentials": {"username": "admin", "password": "admin"},
        }
        staged = {"facts": {}, "briefing": {
            "login_request_hints": [hint]}}
        initial = {"name": "bad", "goal": "g", "probe": [{"name": "p"}],
                   "actions": [{"name": "reach_authenticated_request",
                                "steps": [
                                    {"kind": "http_request", "args": {
                                        "method": "GET", "path": "/login.html",
                                        "host": "192.168.0.1", "port": 80,
                                        "headers": {}, "body": ""}},
                                    {"kind": "http_request", "args": {
                                        "method": "POST", "path": "/login.html",
                                        "host": "192.168.0.1", "port": 80,
                                        "headers": {},
                                        "body": ""}},
                                ]}]}
        seen = []

        def attempt(adapter):
            seen.append(json.loads(json.dumps(adapter)))
            return {"status": "accepted"}

        loop = AutoRepairLoop(
            Path("/tmp/not-created"), staged, initial,
            lambda *a, **k: json.dumps(initial), max_rounds=3,
            attempt_fn=attempt)
        result = loop.run()
        self.assertEqual(result["status"], "accepted")
        self.assertEqual(result["rounds"], 2)
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0]["actions"][0]["steps"][1]["args"]["path"],
                         "/login/Auth")
        self.assertEqual(
            result["repair_history"][0]["login_fallback"]["strategy"],
            "js_request")

    def test_probe_adoption_gaps_list_missing_structural_steps(self):
        probe_steps = [
            {"kind": "ensure_dummy_interface",
             "args": {"name": "br0", "cidr": "192.168.123.254/24"}},
            {"kind": "write_text", "args": {"path": "/dev/mtd3", "text": ""}},
            {"kind": "start_process",
             "args": {"argv": ["/usr/sbin/csmanuds", "-p",
                               "/var/run/csman.pid"]}},
            {"kind": "wait_path", "args": {"path": "/tmp/csman/s",
                                            "timeout": 20}},
            {"kind": "patch_file",
             "args": {"path": "/usr/bin/httpd", "offset": 141952,
                      "hex": "00088052c0035fd6"}},
            {"kind": "wait_port", "args": {"port": 80,
                                            "host": "192.168.123.254"}},
        ]
        adapter = {"actions": [{"steps": [
            {"kind": "write_text",
             "args": {"path": "/dev/mtd3", "text": ""}},
            {"kind": "start_process",
             "args": {"argv": ["/usr/sbin/csmanuds", "-p",
                               "/var/run/csman.pid"]}},
            {"kind": "wait_path",
             "args": {"path": "/tmp/csman/s", "timeout": 20}},
            {"kind": "wait_port",
             "args": {"port": 80, "host": "127.0.0.1"}},
        ]}]}
        gaps = probe_adoption_gaps(probe_steps, adapter)
        self.assertEqual(
            [(g["kind"], g["args"]) for g in gaps],
            [("ensure_dummy_interface",
              {"name": "br0", "cidr": "192.168.123.254/24"}),
             ("patch_file",
              {"path": "/usr/bin/httpd", "offset": 141952,
               "hex": "00088052c0035fd6"}),
             ("wait_port", {"port": 80, "host": "192.168.123.254"})])

    def test_repair_message_marks_missing_critical_probe_steps(self):
        probe = {"status": "profile_proposed", "probe_steps": [
            {"kind": "ensure_dummy_interface",
             "args": {"name": "br0", "cidr": "192.168.0.1/24"}}]}
        msgs = build_repair_messages(
            {"facts": {}, "briefing": {}}, {"actions": []},
            {"status": "step_failed", "history": []},
            runtime_probe=probe)
        user = json.loads(msgs[1]["content"])
        self.assertTrue(user["runtime_probe"]["missing_critical_steps"])

    def test_repair_prompt_includes_login_form_hints(self):
        staged = {"facts": {}, "briefing": {
            "login_form_hints": [{"path": "www/login.asp",
                                  "base64_fields": ["login_name"]}],
            "login_request_hints": [{"path": "www/js/login.js",
                                     "endpoint": "/login/Auth"}]}}
        msgs = build_repair_messages(
            staged, {"actions": []}, {"status": "step_failed", "history": []})
        user = json.loads(msgs[1]["content"])
        self.assertEqual(
            user["briefing"]["login_form_hints"][0]["path"],
            "www/login.asp")
        self.assertEqual(
            user["briefing"]["login_request_hints"][0]["endpoint"],
            "/login/Auth")
        self.assertIn("LOGIN REQUEST", msgs[0]["content"])

    def test_httpd_start_args_fallback_adds_www_and_port(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            (root / "www").mkdir(parents=True)
            adapter = {"actions": [{"name": "start", "steps": [
                {"kind": "start_process", "args": {"argv": ["/sbin/httpd"]}},
                {"kind": "wait_port",
                 "args": {"port": 80, "host": "192.168.0.50"}}]}]}
            result = {"status": "step_failed",
                      "failed_action": "start",
                      "history": [{"step": {"kind": "wait_port"},
                                   "result": {"ok": False,
                                              "error": "port timed out"}}]}
            updated, meta = apply_httpd_start_args_fallback(
                adapter, root, result)
        self.assertEqual(meta["applied"], 1)
        self.assertEqual(meta["strategy"], "httpd_start_args")
        self.assertEqual(
            updated["actions"][0]["steps"][0]["args"]["argv"],
            ["/sbin/httpd", "-h", "/www", "-p", "80"])
        self.assertEqual(
            adapter["actions"][0]["steps"][0]["args"]["argv"],
            ["/sbin/httpd"])

    def test_httpd_start_args_fallback_skips_unneeded_cases(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            (root / "www").mkdir(parents=True)
            adapter = {"actions": [{"name": "start", "steps": [
                {"kind": "start_process",
                 "args": {"argv": ["/sbin/httpd", "-h", "/www", "-p", "80"]}},
                {"kind": "wait_port", "args": {"port": 80}}]}]}
            result = {"status": "step_failed",
                      "history": [{"step": {"kind": "wait_port"},
                                   "result": {"ok": False}}]}
            updated, meta = apply_httpd_start_args_fallback(
                adapter, root, result)
            self.assertEqual(meta["applied"], 0)
            self.assertEqual(updated, adapter)
            updated, meta = apply_httpd_start_args_fallback(
                adapter, root, {"status": "accepted", "history": []})
            self.assertEqual(meta["applied"], 0)

    def test_invalid_repair_response_is_retried_with_feedback(self):
        initial = {"name": "bad", "goal": "g", "probe": [{"name": "p"}],
                   "actions": [{"name": "a", "steps": []}]}
        fixed = {"name": "fixed", "goal": "g", "probe": [{"name": "p"}],
                 "actions": [{"name": "a", "steps": []}]}
        seen = []

        def chat(config, messages, max_tokens=None):
            seen.append(messages)
            if len(seen) == 1:
                return '{"actions":[]}'
            return json.dumps(fixed)

        def attempt(adapter):
            if adapter.get("name") == "fixed":
                return {"status": "accepted", "history": []}
            return {"status": "step_failed", "failed_action": "a",
                    "history": []}

        result = AutoRepairLoop(
            Path(tempfile.gettempdir()), {}, initial, chat,
            max_rounds=3, attempt_fn=attempt).run()
        self.assertEqual(result["status"], "accepted")
        self.assertEqual(len(seen), 2)
        self.assertIn("adapter.name is required", seen[1][-1]["content"])

    def test_repair_dropping_working_steps_is_retried_with_feedback(self):
        initial = {"name": "bad", "goal": "g", "probe": [{"name": "p"}],
                   "actions": [{"name": "a", "steps": [
                       {"kind": "mkdir", "args": {"path": "var/run"}}]}]}
        regressed = {"name": "regressed", "goal": "g",
                     "probe": [{"name": "p"}],
                     "actions": [{"name": "dirs", "steps": [
                         {"kind": "mkdir", "args": {"path": "var/other"}}]}]}
        fixed = {"name": "fixed", "goal": "g", "probe": [{"name": "p"}],
                 "actions": [{"name": "a", "steps": [
                     {"kind": "start_process", "args": {"argv": ["httpd"]}},
                     {"kind": "wait_port", "args": {"port": 80}},
                     {"kind": "http_request",
                      "args": {"method": "POST", "path": "/login"}}]}]}
        seen = []

        def chat(config, messages, max_tokens=None):
            seen.append(messages)
            if len(seen) == 1:
                return json.dumps(regressed)
            return json.dumps(fixed)

        def attempt(adapter):
            if adapter.get("name") == "fixed":
                return {"status": "accepted", "history": []}
            return {
                "status": "acceptance_failed",
                "history": [
                    {"step": {"kind": "start_process"},
                     "result": {"ok": True}},
                    {"step": {"kind": "wait_port"},
                     "result": {"ok": True}},
                    {"step": {"kind": "http_request"},
                     "result": {"ok": True, "status": 200}},
                ],
            }

        result = AutoRepairLoop(
            Path(tempfile.gettempdir()), {}, initial, chat,
            max_rounds=3, attempt_fn=attempt).run()
        self.assertEqual(result["status"], "accepted")
        self.assertEqual(len(seen), 2)
        self.assertIn("dropped successful core step group", seen[1][-1]["content"])

    def test_httpd_start_args_fallback_skips_competing_service_start(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            (root / "www").mkdir(parents=True)
            adapter = {"actions": [{"name": "start", "steps": [
                {"kind": "start_process",
                 "args": {"argv": ["/bin/sh", "sbin/rc"]}},
                {"kind": "start_process", "args": {"argv": ["/sbin/httpd"]}},
                {"kind": "wait_port", "args": {"port": 80}}]}]}
            result = {"status": "step_failed",
                      "history": [{"step": {"kind": "wait_port"},
                                   "result": {"ok": False}}]}
            updated, meta = apply_httpd_start_args_fallback(
                adapter, root, result)
            self.assertEqual(meta["applied"], 0)
            self.assertEqual(updated, adapter)

    def test_init_runtime_probe_enters_repair_prompt_once(self):
        failure = {"status": "step_failed", "failed_action": "start",
                   "history": [{"step": {"kind": "wait_port"},
                                "result": {"ok": False,
                                           "error": "port timed out"}}]}
        fixed = {"name": "fixed", "goal": "g", "probe": [{"name": "p"}],
                 "actions": [{"name": "a", "steps": []}]}
        initial = {"name": "bad", "goal": "g", "probe": [{"name": "p"}],
                   "actions": [{"name": "a", "steps": [
                       {"kind": "wait_port", "args": {
                           "host": "192.168.0.1", "port": 8080}}]}]}
        seen = []
        probe_calls = []
        probe_kwargs = []

        def chat(config, messages, max_tokens=None):
            seen.append(messages)
            return json.dumps(fixed)

        def probe(**kwargs):
            probe_calls.append(1)
            probe_kwargs.append(kwargs)
            return {
                "schema": "mango-init-runtime/1", "status": "observed",
                "plan": {"mode": "inittab", "source": "inittab:sysinit",
                         "warnings": []},
                "steps": [], "started_steps": 1, "failed_steps": 0,
                "cleanup": "terminated",
                "final_runtime": {
                    "processes": [{
                        "pid": 123, "ppid": 1, "state": "S",
                        "target_binary": "/bin/httpd",
                        "binary_sha256": "a" * 64,
                    }],
                    "listeners": [{
                        "protocol": "tcp", "address": "0.0.0.0",
                        "port": 80, "owner_pids": [123],
                        "owners": [{"pid": 123,
                                    "target_binary": "/bin/httpd"}],
                    }],
                    "blockers": [],
                },
            }

        loop = AutoRepairLoop(
            Path("/tmp/not-created"), {"facts": {}, "briefing": {}},
            initial, chat, max_rounds=2, attempt_fn=lambda adapter: failure,
            init_runtime_probe=True, init_probe_fn=probe)
        result = loop.run()
        self.assertEqual(result["status"], "budget_exhausted")
        self.assertEqual(probe_calls, [1])
        self.assertEqual(
            probe_kwargs[0]["wait_for"],
            [{"kind": "port", "port": 8080, "host": "192.168.0.1"}])
        self.assertEqual(probe_kwargs[0]["wait_timeout"], 20.0)
        self.assertEqual(len(seen), 1)
        user = json.loads(seen[0][1]["content"])
        self.assertEqual(user["init_runtime"]["mode"], "inittab")
        self.assertEqual(user["init_runtime"]["listeners"][0]["port"], 80)
        self.assertIn("INIT RUNTIME", seen[0][0]["content"])
        self.assertEqual(
            result["repair_history"][0]["init_runtime"]["listeners"], 1)
        self.assertEqual(
            result["trace"][0]["init_runtime"]["processes"][0]["pid"], 123)

    def test_init_runtime_probe_is_not_run_after_immediate_acceptance(self):
        probe_calls = []
        loop = AutoRepairLoop(
            Path("/tmp/not-created"), {"facts": {}, "briefing": {}},
            {"name": "bad", "actions": []},
            lambda *a, **k: "{}", max_rounds=2,
            attempt_fn=lambda adapter: {"status": "accepted"},
            init_runtime_probe=True,
            init_probe_fn=lambda: probe_calls.append(1))
        result = loop.run()
        self.assertEqual(result["status"], "accepted")
        self.assertEqual(probe_calls, [])

    def test_safe_init_blocker_step_is_attempted_before_llm(self):
        initial = {
            "name": "bad", "goal": "g", "probe": [{"name": "p"}],
            "actions": [{"name": "start", "steps": [
                {"kind": "start_process",
                 "args": {"argv": ["/bin/httpd"]}}]}],
        }
        failure = {"status": "step_failed", "failed_action": "start",
                   "history": [{"step": {"kind": "start_process",
                                         "args": {"argv": ["/bin/httpd"]}},
                                "result": {"ok": False,
                                           "returncode": 1,
                                           "output": "Cannot open /dev/mtd3"}}]}
        seen_adapters = []
        chat_calls = []

        def attempt(adapter):
            seen_adapters.append(json.loads(json.dumps(adapter)))
            paths = [
                (step.get("args") or {}).get("path")
                for action in adapter.get("actions") or []
                for step in action.get("steps") or []
                if step.get("kind") == "write_text"
            ]
            if "/dev/mtd3" in paths:
                return {"status": "accepted"}
            return failure

        def chat(*args, **kwargs):
            chat_calls.append(1)
            return "{}"

        def probe(**kwargs):
            return {
                "schema": "mango-init-runtime/1",
                "status": "observed",
                "plan": {"mode": "inittab", "warnings": []},
                "steps": [],
                "blockers": [{
                    "kind": "missing_path", "resource": "/dev/mtd3",
                    "layer": "device_or_kernel", "tier_hint": "A_or_B",
                    "roadblock": "device_file_missing",
                    "evidence": "/dev/mtd3: No such file or directory",
                }],
                "final_runtime": {"processes": [], "listeners": [],
                                  "blockers": []},
            }

        loop = AutoRepairLoop(
            Path("/tmp/not-created"), {"facts": {}, "briefing": {}},
            initial, chat, max_rounds=4, attempt_fn=attempt,
            init_runtime_probe=True, init_probe_fn=probe)
        result = loop.run()
        self.assertEqual(result["status"], "accepted")
        self.assertEqual(len(seen_adapters), 2)
        self.assertEqual(chat_calls, [])
        second_paths = [
            (step.get("args") or {}).get("path")
            for action in seen_adapters[1].get("actions") or []
            for step in action.get("steps") or []
            if step.get("kind") == "write_text"
        ]
        self.assertEqual(second_paths, ["/dev/mtd3"])
        self.assertEqual(
            result["repair_history"][0]["init_intervention"]["applied"], 1)
        self.assertEqual(
            result["repair_history"][0]["init_intervention"]["source"],
            "init_runtime.blockers")

    def test_init_probe_cache_reaches_later_llm_rounds(self):
        failure = {"status": "step_failed", "failed_action": "wait",
                   "history": [{"step": {"kind": "wait_port"},
                                "result": {"ok": False,
                                           "error": "port timed out"}}]}
        initial = {"name": "bad", "goal": "g", "probe": [{"name": "p"}],
                   "actions": [{"name": "a", "steps": []}]}
        seen = []
        calls = [0]

        def chat(config, messages, max_tokens=None):
            calls[0] += 1
            seen.append(messages)
            return json.dumps({
                "name": f"fixed-{calls[0]}", "goal": "g",
                "probe": [{"name": "p"}],
                "actions": [{"name": "a", "steps": []}],
            })

        probe_calls = []

        def probe(**kwargs):
            probe_calls.append(1)
            return {
                "schema": "mango-init-runtime/1", "status": "observed",
                "plan": {"mode": "inittab", "warnings": []},
                "steps": [], "blockers": [{
                    "kind": "wait_timeout", "resource": "tcp:127.0.0.1:80",
                    "layer": "runtime", "tier_hint": "A",
                    "requires_tier_b": False,
                }],
                "final_runtime": {"processes": [], "listeners": [],
                                  "blockers": []},
            }

        loop = AutoRepairLoop(
            Path("/tmp/not-created"), {"facts": {}, "briefing": {}},
            initial, chat, max_rounds=4,
            attempt_fn=lambda adapter: failure,
            init_runtime_probe=True, init_probe_fn=probe)
        result = loop.run()
        self.assertEqual(probe_calls, [1])
        self.assertGreaterEqual(len(seen), 2)
        for messages in seen:
            user = json.loads(messages[1]["content"])
            self.assertEqual(user["init_runtime"]["mode"], "inittab")
            self.assertEqual(user["init_runtime"]["blockers"][0]["kind"],
                             "wait_timeout")
        self.assertEqual(result["status"], "budget_exhausted")

    def test_init_wait_conditions_include_expected_service_binary(self):
        adapter = {"actions": [
            {"name": "start", "steps": [
                {"kind": "start_process",
                 "args": {"argv": ["/usr/sbin/httpd"]}}]},
            {"name": "ready", "steps": [
                {"kind": "wait_port",
                 "args": {"host": "192.168.0.1", "port": 8080}}]},
        ]}
        conditions = AutoRepairLoop._init_wait_conditions(
            adapter, ["/usr/sbin/httpd"])
        self.assertEqual(conditions[0]["port"], 8080)
        self.assertIn("/usr/sbin/httpd",
                      conditions[0]["expected_binaries"])

    def test_apply_runtime_asset_steps_copies_assets_and_merges_env(self):
        adapter = {"name": "a", "actions": [
            {"name": "prepare", "steps": [{"kind": "mkdir", "args": {}}]},
            {"name": "start", "steps": [
                {"kind": "start_process",
                 "args": {"argv": ["/bin/cfmd"]}},
                {"kind": "start_process",
                 "args": {"argv": ["/bin/httpd"]}},
            ]},
        ]}
        probe = {
            "host_assets": [
                {"src": "/assets/libnvram_shim.so",
                 "dst": "/lib/libnvram_shim.so"},
                {"src": "/assets/nvram", "dst": "/dev/nvram"},
            ],
            "probe_steps": [
                {"kind": "start_process", "args": {
                    "argv": ["/bin/cfmd"], "env": {
                        "QEMU_SET_ENV":
                            "LD_PRELOAD=/lib/libnvram_shim.so"}}},
                {"kind": "start_process", "args": {
                    "argv": ["/bin/httpd"], "env": {
                        "QEMU_SET_ENV":
                            "LD_PRELOAD=/lib/libnvram_shim.so"}}},
            ],
        }
        updated, meta = apply_runtime_asset_steps(adapter, probe)
        self.assertEqual(meta["applied"], 4)
        self.assertEqual(len(meta["asset_copies"]), 2)
        self.assertEqual(len(meta["env_updates"]), 2)
        self.assertEqual([a["name"] for a in updated["actions"]],
                         ["prepare", "runtime_probe_assets", "start"])
        start = updated["actions"][2]["steps"]
        self.assertEqual(
            start[0]["args"]["env"]["QEMU_SET_ENV"],
            "LD_PRELOAD=/lib/libnvram_shim.so")
        self.assertEqual(
            start[1]["args"]["env"]["QEMU_SET_ENV"],
            "LD_PRELOAD=/lib/libnvram_shim.so")
        self.assertNotIn("env", adapter["actions"][1]["steps"][0]["args"])
        again, again_meta = apply_runtime_asset_steps(updated, probe)
        self.assertEqual(again_meta["applied"], 0)
        self.assertEqual(again, updated)

    def test_repair_loop_applies_runtime_assets_without_calling_llm(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            (root / "bin").mkdir(parents=True)
            (root / "etc/init.d").mkdir(parents=True)
            (root / "bin/cfmd").write_bytes(
                b"cfmd\x00/var/cfm_socket\x00")
            (root / "bin/httpd").write_bytes(
                b"httpd\x00killall -9 cfmd\x00")
            (root / "etc/init.d/rcS").write_text(
                "#!/bin/sh\ncfmd &\n", encoding="utf-8")
            assets = Path(tmp) / "assets"
            assets.mkdir()
            (assets / "libnvram_shim.so").write_bytes(b"shim")
            (assets / "nvram").write_bytes(b"lan_ipaddr=192.168.0.1\x00")
            initial = {
                "name": "ac15-runtime", "goal": "g",
                "probe": [{"name": "p"}],
                "actions": [{"name": "start", "steps": [
                    {"kind": "start_process",
                     "args": {"argv": ["/bin/cfmd"]}},
                    {"kind": "start_process",
                     "args": {"argv": ["/bin/httpd"]}},
                ]}],
            }
            failure = {
                "status": "step_failed", "failed_action": "start",
                "history": [{
                    "step": {"kind": "wait_port",
                             "args": {"host": "192.168.0.1", "port": 80}},
                    "result": {"ok": False, "error": "port timed out"},
                }],
            }
            calls = []

            def attempt(adapter):
                calls.append(adapter)
                if len(calls) == 1:
                    return failure
                steps = [
                    step for action in adapter.get("actions") or []
                    for step in (action.get("steps") or [])
                ]
                self.assertTrue(any(
                    step.get("kind") == "copy_host_file"
                    and (step.get("args") or {}).get("dst")
                    == "/lib/libnvram_shim.so" for step in steps))
                self.assertTrue(any(
                    step.get("kind") == "copy_host_file"
                    and (step.get("args") or {}).get("dst")
                    == "/dev/nvram" for step in steps))
                for argv in ("/bin/cfmd", "/bin/httpd"):
                    matching = [
                        step for step in steps
                        if step.get("kind") == "start_process"
                        and (step.get("args") or {}).get("argv") == [argv]
                    ]
                    self.assertTrue(matching)
                    self.assertEqual(
                        matching[0]["args"]["env"]["QEMU_SET_ENV"],
                        "LD_PRELOAD=/lib/libnvram_shim.so")
                return {"status": "accepted", "history": []}

            def chat(*_args, **_kwargs):
                raise AssertionError("LLM must not be called")

            with patch.dict(os.environ, {
                    "MANGO_PROBE_ASSET_ROOTS": str(assets)}):
                loop = AutoRepairLoop(
                    root, {"facts": {}, "briefing": {},
                           "service_script": "etc/init.d/rcS"},
                    initial, chat, max_rounds=2, max_tokens=10,
                    attempt_fn=attempt, init_runtime_probe=False)
                result = loop.run()
        self.assertEqual(result["status"], "accepted")
        self.assertEqual(result["rounds"], 2)
        self.assertEqual(len(calls), 2)
        intervention = result["repair_history"][0][
            "runtime_asset_intervention"]
        self.assertEqual(intervention["applied"], 4)
        self.assertEqual(intervention["source"],
                         "runtime_probe.host_assets")


if __name__ == "__main__":
    unittest.main()
