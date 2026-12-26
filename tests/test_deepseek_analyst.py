import json
import unittest
from pathlib import Path

from mango.dynamic.deepseek_analyst import (
    DeepSeekAnalyst, SYSTEM_PROMPT, _auto_repair, _http_remote_disconnect,
)


def _adapter(path="/"):
    return {
        "name": "t", "goal": "g",
        "probe": [{"kind": "wait_path",
                   "args": {"path": "usr/sbin/httpd", "timeout": 1}}],
        "actions": [{"name": "a", "steps": [
            {"kind": "http_request",
             "args": {"method": "GET", "path": path, "port": 80}}]}],
    }


def _adapter_with_wait_port(timeout=10):
    a = _adapter()
    a["actions"].insert(0, {"name": "wait", "steps": [
        {"kind": "wait_port", "args": {"port": 80, "timeout": timeout}}]})
    return a


def _remote_disconnect(adapter):
    path = adapter["actions"][0]["steps"][0]["args"]["path"]
    return {"status": "step_failed",
            "failed_action": "authenticated_http_request",
            "acceptance": None,
            "history": [{"action": "authenticated_http_request",
                         "kind": "http_request",
                         "step": {"kind": "http_request",
                                  "args": {"path": path}},
                         "error": "RemoteDisconnected: Remote end closed "
                                  "connection without response"}]}


def _accepted(adapter):
    path = adapter["actions"][-1]["steps"][-1]["args"]["path"]
    return {"status": "accepted",
            "acceptance": {"present": True, "passed": True,
                           "checks": [{"kind": "http_status", "ok": True}]},
            "history": [{"action": "authenticated_http_request",
                         "kind": "http_request",
                         "step": {"kind": "http_request",
                                  "args": {"path": path}},
                         "result": {"ok": True, "status": 200}}]}


class _ScriptedChat:
    def __init__(self, replies):
        self.replies = list(replies)
        self.calls = 0

    def __call__(self, config, messages, *, max_tokens=None, temperature=None):
        if self.calls < len(self.replies):
            reply = self.replies[self.calls]
            self.calls += 1
            return reply
        return json.dumps({"tool": "submit_adapter", "adapter": _adapter()})


class TestAutoRepair(unittest.TestCase):
    def test_auto_repair_adds_dev_nvram(self):
        d = {"status": "step_failed",
             "failed_action": "bootstrap_nvram_admin_defaults",
             "history": [{"error": "chroot: /dev/nvram: No such file or directory"}]}
        fixed, reason = _auto_repair(_adapter(), d)
        self.assertEqual(reason, "add_empty_dev_nvram")
        self.assertEqual(fixed["actions"][0]["name"], "ensure_devices")
        self.assertEqual(fixed["actions"][0]["steps"][0]["args"]["path"],
                         "dev/nvram")

    def test_auto_repair_raises_wait_port_timeout(self):
        d = {"status": "step_failed", "failed_action": "start_httpd_service",
             "history": [{"step": {"kind": "wait_port"},
                          "result": {"ok": False, "error": "port timed out"}}]}
        fixed, reason = _auto_repair(_adapter_with_wait_port(10), d)
        self.assertEqual(reason, "raise_wait_port_timeout_40")
        wait = [s for a in fixed["actions"] for s in a["steps"]
                if s.get("kind") == "wait_port"][0]
        self.assertEqual(wait["args"]["timeout"], 40)

    def test_http_remote_disconnect_detected(self):
        self.assertTrue(_http_remote_disconnect(_remote_disconnect(_adapter())))
        self.assertFalse(_http_remote_disconnect(_accepted(_adapter())))

    def test_http_disconnect_does_not_depend_on_action_name(self):
        d = _remote_disconnect(_adapter())
        d["failed_action"] = "reach_authenticated_request"
        self.assertTrue(_http_remote_disconnect(d))

    def test_wait_port_repair_does_not_depend_on_action_name(self):
        d = {"status": "step_failed", "failed_action": "start_httpd",
             "history": [{"step": {"kind": "wait_port"},
                          "result": {"ok": False, "error": "port timed out"}}]}
        fixed, reason = _auto_repair(_adapter_with_wait_port(10), d)
        self.assertEqual(reason, "raise_wait_port_timeout_40")
        self.assertEqual(fixed["actions"][0]["steps"][0]["args"]["timeout"], 40)


class TestDeepSeekAnalyst(unittest.TestCase):
    def _analyst(self, chat, attempt, shell=None):
        return DeepSeekAnalyst(
            Path("/tmp/rootfs"), {}, _adapter("/"), chat,
            attempt_fn=attempt,
            shell_fn=shell or (lambda c: {"exit_code": 0, "stdout": ""}))

    def test_endpoint_fallback_accepts_next_path(self):
        def attempt(adapter):
            path = adapter["actions"][-1]["steps"][-1]["args"]["path"]
            if path == "/login.cgi":
                return _accepted(adapter)
            return _remote_disconnect(adapter)

        a = self._analyst(_ScriptedChat([]), attempt)
        res, note = a._endpoint_fallback(_adapter("/"),
                                         _remote_disconnect(_adapter("/")))
        self.assertEqual(note, "endpoint_fallback / -> /login.cgi")
        self.assertEqual(res["status"], "accepted")

    def test_qemu_auto_repair_from_elf_machine(self):
        a = self._analyst(
            _ScriptedChat([]), lambda ad: _accepted(ad),
            shell=lambda c: {"exit_code": 0,
                             "stdout": json.dumps({"machine": 8, "big": True})})
        d = {"status": "step_failed",
             "history": [{"step": {"kind": "start_process",
                                   "args": {"argv": ["/sbin/httpd"]}},
                          "error": "AdapterStepError: qemu-*-static missing in rootfs"}]}
        fixed, reason = a._auto_qemu_repair(_adapter(), d)
        self.assertEqual(reason, "auto_copy_qemu_mips")
        step = fixed["actions"][0]["steps"][0]
        self.assertEqual(step["kind"], "copy_host_file")
        self.assertEqual(step["args"]["src"], "/usr/bin/qemu-mips-static")

    def test_dev_nvram_inserted_inside_failing_action_before_commit(self):
        adapter = {
            "name": "t", "goal": "g",
            "probe": [{"kind": "wait_path", "args": {"path": "usr/sbin/httpd"}}],
            "actions": [{"name": "prepare", "steps": [
                {"kind": "mkdir", "args": {"path": "tmp/var"}}]},
                {"name": "bootstrap", "steps": [
                {"kind": "write_text",
                 "args": {"path": "var/etc/nvram.conf", "text": "x=1\n"}},
                {"kind": "chroot_exec",
                 "args": {"argv": ["usr/sbin/nvram", "commit"]}}]}],
        }
        d = {"status": "step_failed", "history": [{
            "action": "bootstrap", "step_index": 1,
            "error": "/dev/nvram: No such file or directory"}]}
        fixed, reason = _auto_repair(adapter, d)
        self.assertEqual(reason, "add_empty_dev_nvram")
        steps = fixed["actions"][1]["steps"]
        self.assertEqual(len(steps), 3)
        self.assertEqual(steps[1]["kind"], "write_text")
        self.assertEqual(steps[1]["args"]["path"], "dev/nvram")
        self.assertEqual(steps[2]["kind"], "chroot_exec")
        dirs = [s.get("args", {}).get("path")
                for s in fixed["actions"][0]["steps"] if s.get("kind") == "mkdir"]
        self.assertIn("tmp/var/run", dirs)
        self.assertIn("tmp/var/log", dirs)

    def test_auto_openssl_conf_repair_after_wait_timeout(self):
        adapter = {
            "name": "t", "goal": "g",
            "probe": [{"kind": "wait_path", "args": {"path": "usr/sbin/httpd"}}],
            "actions": [{"name": "start", "steps": [
                {"kind": "start_process", "args": {"argv": ["usr/sbin/httpd"]}},
                {"kind": "wait_port", "args": {"port": 80, "timeout": 40}}]}],
        }
        a = self._analyst(_ScriptedChat([]), lambda ad: _accepted(ad),
                          shell=lambda c: {"exit_code": 0, "stdout": "YES\n"})
        d = {"status": "step_failed", "history": [
            {"step": {"kind": "wait_port", "args": {"port": 80, "timeout": 40}},
             "result": {"ok": False, "error": "port timed out"}}]}
        fixed, reason = a._auto_openssl_conf_repair(adapter, d)
        self.assertEqual(reason, "auto_copy_openssl_cnf")
        copied = [s for act in fixed["actions"] for s in act.get("steps", [])
                  if s.get("kind") == "copy_file"][0]
        self.assertEqual(copied["args"]["src"], "rom/etc/openssl.cnf")
        self.assertEqual(copied["args"]["dst"], "tmp/etc/openssl.cnf")

    def test_dir615_var_not_directory_is_fixed(self):
        seen = []

        def shell(c):
            seen.append(c)
            return {"exit_code": 0, "stdout": ""}

        adapter = {
            "name": "t", "goal": "g", "probe": [{"kind": "wait_path",
                                                  "args": {"path": "sbin/httpd"}}],
            "actions": [{"name": "start_httpd_service", "steps": [{
                "kind": "chroot_exec", "args": {"argv": ["/sbin/httpd"]}}]}],
        }
        d = {"status": "step_failed", "history": [{
            "action": "start_httpd_service", "step_index": 0,
            "step": {"kind": "chroot_exec", "args": {"argv": ["/sbin/httpd"]}},
            "result": {"ok": False, "returncode": 20,
                       "stderr": "/var/run/httpd.pid: Not a directory\n"}}]}
        a = self._analyst(_ScriptedChat([]), lambda ad: _accepted(ad), shell=shell)
        fixed, reason = a._auto_dir615_repair(adapter, d)
        self.assertEqual(reason, "repair_var_as_directory")
        self.assertTrue(any("rm -f" in c and "var" in c for c in seen))

    def test_dir615_chroot_timeout_is_converted_to_start_process(self):
        adapter = {
            "name": "t", "goal": "g", "probe": [{"kind": "wait_path",
                                                  "args": {"path": "sbin/httpd"}}],
            "actions": [{"name": "start_httpd_service", "steps": [{
                "kind": "chroot_exec",
                "args": {"argv": ["/sbin/httpd"], "env": {"PATH": "/sbin"},
                         "stdout_to": "/tmp/httpd.log"}}]}],
        }
        d = {"status": "step_failed", "history": [{
            "action": "start_httpd_service", "step_index": 0,
            "step": adapter["actions"][0]["steps"][0],
            "error": "TimeoutExpired: Command 'chroot ... httpd' timed out after 10 seconds"}]}
        a = self._analyst(_ScriptedChat([]), lambda ad: _accepted(ad))
        fixed, reason = a._auto_dir615_repair(adapter, d)
        self.assertEqual(reason, "convert_chroot_exec_to_start_process")
        step = fixed["actions"][0]["steps"][0]
        self.assertEqual(step["kind"], "start_process")
        self.assertEqual(step["args"]["argv"], ["/sbin/httpd"])
        self.assertNotIn("stdout_to", step["args"])

    def test_missing_httpd_executable_is_resolved_by_find(self):
        adapter = {
            "name": "t", "goal": "g", "probe": [{"kind": "wait_path",
                                                  "args": {"path": "sbin/httpd"}}],
            "actions": [{"name": "start_httpd", "steps": [{
                "kind": "start_process",
                "args": {"argv": ["/usr/sbin/httpd", "-h", "/www"]}}]}],
        }
        d = {"status": "preflight_failed",
             "warnings": ["action[2] start_httpd step[0]: "
                          "executable does not exist: /usr/sbin/httpd"]}
        a = self._analyst(_ScriptedChat([]), lambda ad: _accepted(ad),
                          shell=lambda c: {"exit_code": 0,
                                           "stdout": "/tmp/rootfs/sbin/httpd\n"})
        fixed, reason = a._auto_qemu_repair(adapter, d)
        self.assertEqual(reason, "resolve_executable_httpd_to_/sbin/httpd")
        self.assertEqual(fixed["actions"][0]["steps"][0]["args"]["argv"][0],
                         "/sbin/httpd")

    def test_qemu_argv_preflight_stripped(self):
        adapter = {
            "name": "t", "goal": "g", "probe": [{"kind": "wait_path",
                                                  "args": {"path": "sbin/httpd"}}],
            "actions": [{"name": "start", "steps": [{
                "kind": "chroot_exec",
                "args": {"argv": ["/qemu-mips-static", "/sbin/httpd"]}}]}],
        }
        d = {"status": "preflight_failed",
             "warnings": ["action[2] start_httpd_service step[0]: "
                          "executable does not exist: /qemu-mips-static"]}
        a = self._analyst(_ScriptedChat([]), lambda ad: _accepted(ad))
        fixed, reason = a._auto_qemu_repair(adapter, d)
        self.assertEqual(reason, "strip_qemu_argv_qemu-mips-static")
        self.assertEqual(fixed["actions"][0]["steps"][0]["args"]["argv"],
                         ["/sbin/httpd"])

    def test_qemu_preflight_repair_absolutizes_source(self):
        adapter = {
            "name": "t", "goal": "g", "probe": [{"kind": "wait_path",
                                                  "args": {"path": "usr/sbin/httpd"}}],
            "actions": [{"name": "q", "steps": [{
                "kind": "copy_host_file",
                "args": {"src": "qemu-arm-static", "dst": "qemu-arm-static"}}]}],
        }
        a = self._analyst(_ScriptedChat([]), lambda ad: _accepted(ad),
                          shell=lambda c: {"exit_code": 0, "stdout": "YES\n"})
        d = {"status": "preflight_failed",
             "warnings": ["action[1] install_qemu_arm_static step[0]: "
                          "host copy source does not exist: qemu-arm-static"]}
        fixed, reason = a._auto_qemu_repair(adapter, d)
        self.assertEqual(reason, "absolute_qemu_source_qemu-arm-static")
        self.assertEqual(fixed["actions"][0]["steps"][0]["args"]["src"],
                         "/usr/bin/qemu-arm-static")

    def test_auto_xmldb_repair_inserts_daemon_and_lan_host(self):
        adapter = {
            "name": "t", "goal": "g",
            "probe": [{"kind": "wait_path", "args": {"path": "usr/sbin/httpd"}}],
            "actions": [{"name": "gen", "steps": [{
                "kind": "chroot_exec",
                "args": {"argv": ["/bin/sh", "-c", "xmldbc -P x > /var/run/httpd.conf"]}}]},
                {"name": "req", "steps": [{
                    "kind": "http_request",
                    "args": {"method": "GET", "path": "/", "host": "127.0.0.1"}}]}],
        }

        def shell(c):
            if "image_sign" in c:
                return {"exit_code": 0, "stdout": "sign123\n"}
            return {"exit_code": 0, "stdout": "YES\n"}

        a = self._analyst(_ScriptedChat([]), lambda ad: _accepted(ad), shell=shell)
        result = {"status": "step_failed",
                  "history": [{"step": {"kind": "chroot_exec",
                                         "args": {"argv": ["/bin/sh", "-c", "xmldbc -P x"]}},
                               "result": {"ok": False, "returncode": 255},
                               "error": None}]}
        fixed, reason = a._auto_xmldb_repair(adapter, result)
        self.assertEqual(reason, "auto_start_xmldb_with_image_sign")
        names = [x["name"] for x in fixed["actions"]]
        self.assertIn("auto_start_xmldb", names)
        xstep = fixed["actions"][0]["steps"][1]
        self.assertEqual(xstep["args"]["argv"][:4],
                         ["/usr/sbin/xmldb", "-d", "-n", "sign123"])
        self.assertEqual(fixed["actions"][-1]["steps"][0]["args"]["host"],
                         "192.168.0.1")

    def test_auto_learned_profile_repair_applies_template(self):
        prof = next(p for p in json.loads(
            Path("mango/dynamic/runtime_profiles_learned.json").read_text(encoding="utf-8"))
            if "bin/cfmd" in p.get("signature", []))
        a = self._analyst(
            _ScriptedChat([]), lambda ad: _accepted(ad),
            shell=lambda c: {"exit_code": 0, "stdout": "\n".join(prof["signature"])})
        for status in ("step_failed", "acceptance_failed"):
            fixed, reason = a._auto_learned_profile_repair(
                _adapter(), {"status": status, "history": []})
            self.assertIn("learned_profile", reason)
            self.assertEqual(fixed["actions"], prof["template_actions"])

    def test_auto_context_compaction_triggers_and_keeps_running(self):
        chat = _ScriptedChat([json.dumps({"tool": "submit_adapter",
                                          "adapter": _adapter()})])
        analyst = DeepSeekAnalyst(
            Path("/tmp/rootfs"), {}, _adapter(), chat,
            attempt_fn=lambda a: _accepted(a),
            shell_fn=lambda c: {"exit_code": 0, "stdout": ""},
            compact_chars=1)
        result = analyst.run()
        self.assertEqual(result["status"], "accepted")
        self.assertGreaterEqual(len(result["compactions"]), 1)
        state = json.loads(analyst.messages[1]["content"])
        self.assertIn("current_adapter", state)
        self.assertIn("auto-compacted", state["note"])

    def test_run_scripted_accepts(self):
        chat = _ScriptedChat([json.dumps({"tool": "submit_adapter",
                                          "adapter": _adapter()})])
        a = self._analyst(chat, lambda ad: _accepted(ad))
        result = a.run()
        self.assertEqual(result["status"], "accepted")
        self.assertEqual(result["turns"], 1)

    def test_duplicate_shell_not_reexecuted(self):
        called = []

        def shell(cmd):
            called.append(cmd)
            return {"exit_code": 0, "stdout": "ok"}

        replies = [
            json.dumps({"tool": "shell", "command": "ls /"}),
            json.dumps({"tool": "shell", "command": "ls /"}),
            json.dumps({"tool": "submit_adapter", "adapter": _adapter()}),
        ]
        a = self._analyst(_ScriptedChat(replies),
                          lambda ad: _accepted(ad), shell=shell)
        result = a.run()
        self.assertEqual(result["status"], "accepted")
        self.assertEqual(called, ["ls /"])


class TestAnalystPrompt(unittest.TestCase):
    def test_system_prompt_contains_greenhouse_digest_and_cwd_schema(self):
        self.assertIn("missing_directory|fulfill|mkdir|full", SYSTEM_PROMPT)
        self.assertIn("start_process{argv,env?,cwd?}", SYSTEM_PROMPT)
        self.assertIn("wrong_working_directory|fulfill|start_process|full", SYSTEM_PROMPT)
        self.assertNotIn("dev_proc_path_assumption", SYSTEM_PROMPT)


if __name__ == "__main__":
    unittest.main()
