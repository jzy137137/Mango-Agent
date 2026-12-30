import os
import tempfile
import unittest
from pathlib import Path

from mango.dynamic.discovery_agent import (
    DiscoveryAgent, DiscoveryWorkspace, RuntimeAgentError,
    build_rootfs_briefing, extract_login_form_hints, validate_adapter,
)
from mango.dynamic.staged_discovery import choose_service_script
from mango.analysis.login_request_hints import extract_login_request_hints


class TestDiscoveryWorkspace(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        (root / "etc").mkdir()
        (root / "etc/setup.lua").write_text(
            "http://linksys.com/jnap/nodes/setup/StopBlinkingNodeLed\n"
            "function start_blink()\n", encoding="utf-8")
        (root / "sbin").mkdir()
        (root / "sbin/lighttpd").write_text("ELF", encoding="utf-8")
        (root / "etc/auth_token").write_text("x", encoding="utf-8")
        self.root = root
        self.ws = DiscoveryWorkspace(root)

    def tearDown(self):
        self.tmp.cleanup()

    def test_list_stat_read_search(self):
        listing = self.ws.list_dir(".")
        self.assertEqual({e["path"] for e in listing["entries"]}, {"etc", "sbin"})
        self.assertTrue(self.ws.stat_path("etc/setup.lua")["is_file"])
        self.assertIn("StopBlinkingNodeLed",
                      self.ws.read_text("etc/setup.lua")["text"])
        self.assertEqual(self.ws.find_files("*.lua")["files"], ["etc/setup.lua"])
        self.assertEqual(self.ws.find_files("*/auth*")["files"], ["etc/auth_token"])
        self.assertTrue(self.ws.search_text("StopBlinkingNodeLed")["matches"])

    def test_path_escape_is_rejected(self):
        with self.assertRaises(RuntimeAgentError):
            self.ws.stat_path("../../etc/passwd")

    def test_absolute_symlink_resolves_inside_rootfs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tmp/etc").mkdir(parents=True)
            (root / "tmp/etc/setup.lua").write_text("inside", encoding="utf-8")
            try:
                os.symlink("/tmp/etc", root / "etc")
            except OSError:
                self.skipTest("symlink privilege unavailable on this host")
            ws = DiscoveryWorkspace(root)
            self.assertEqual(ws.read_text("/etc/setup.lua")["text"], "inside")

    def test_search_strings_in_binary(self):
        (self.root / "sbin").mkdir(exist_ok=True)
        (self.root / "sbin/rc").write_bytes(b"\x00\x00httpd &\x00\x00")
        result = self.ws.search_strings("httpd", glob="**/*")
        self.assertTrue(result["matches"])
        self.assertEqual(result["matches"][0]["path"], "sbin/rc")
        self.assertIn("httpd &", result["matches"][0]["text"])

    def test_briefing_and_service_choice_for_rcd_firmware(self):
        (self.root / "etc/rc.d").mkdir(parents=True)
        (self.root / "etc/rc.d/rcS").write_text("#!/bin/sh\nrc init &\n",
                                                encoding="utf-8")
        (self.root / "etc/inittab").write_text(
            "::sysinit:/etc/rc.d/rcS\n", encoding="utf-8")
        (self.root / "sbin/rc").write_bytes(b"\x00httpd &\x00")
        b = build_rootfs_briefing(self.ws)
        self.assertIn("etc/rc.d/rcS", b["rc_scripts"])
        self.assertIn("::sysinit:/etc/rc.d/rcS", b["inittab_lines"][0])
        self.assertTrue(any(x["path"] == "sbin/rc" for x in b["binary_http_hints"]))
        self.assertEqual(choose_service_script(b), "etc/rc.d/rcS")
        # /etc is a chroot-style path inside this rootfs, not the host's /etc.
        self.assertEqual(self.ws.read_text("/etc/setup.lua")["path"], "/etc/setup.lua")
        self.assertIn("StopBlinkingNodeLed", self.ws.read_text("/etc/setup.lua")["text"])
        with self.assertRaises(RuntimeAgentError):
            self.ws.stat_path("../../etc/passwd")

    def test_login_form_hints_extract_base64_fields(self):
        (self.root / "www").mkdir()
        (self.root / "www/login.asp").write_text(
            '<script>\n'
            'function encode_base64(x){return x;}\n'
            'function check(){\n'
            'get_by_id("login_name").value=encode_base64(get_by_id("login_n").value);\n'
            'get_by_id("login_pass").value=encode_base64(pwd);\n'
            'get_by_id("graph_id").value=encode_base64(get_by_id("graph_id").value);\n'
            '}\n</script>\n'
            '<form name="form1" action="login.cgi" method="post">\n'
            '<input type="hidden" name="login_name">\n'
            '<input type="hidden" name="login_pass">\n'
            '<input type="hidden" name="graph_id" value="<% token %>">\n'
            '<input type="password" name="log_pass">\n'
            '<input type="submit" name="login" value="1">\n'
            '</form>\n', encoding="utf-8")
        hints = extract_login_form_hints(self.root, ["www/login.asp"])
        self.assertEqual(hints[0]["path"], "www/login.asp")
        form = hints[0]["forms"][0]
        self.assertEqual(form["action"], "login.cgi")
        self.assertEqual(form["method"], "POST")
        self.assertIn("graph_id", form["hidden_fields"])
        self.assertIn("login_name", form["hidden_fields"])
        self.assertIn("login_name", hints[0]["base64_fields"])
        self.assertIn("login_pass", hints[0]["base64_fields"])
        self.assertTrue(any("encode_base64" in line
                            for line in hints[0]["encoding_evidence"]))
        briefing = build_rootfs_briefing(self.ws)
        self.assertEqual(briefing["login_form_hints"][0]["path"],
                         "www/login.asp")

    def test_login_candidates_include_main_login_filename(self):
        (self.root / "www").mkdir()
        (self.root / "www/Main_Login.asp").write_text(
            '<form action="login_v2.cgi" method="post">'
            '<input type="text" name="login_username">'
            '<input type="password" name="login_passwd">'
            '</form>', encoding="utf-8")
        briefing = build_rootfs_briefing(self.ws)
        self.assertIn("www/Main_Login.asp",
                      briefing["login_page_candidates"])
        self.assertEqual(
            briefing["login_form_hints"][0]["forms"][0]["action"],
            "login_v2.cgi")

    def test_login_request_hints_extract_ajax_fields_and_defaults(self):
        (self.root / "www/js").mkdir(parents=True)
        (self.root / "www/login.html").write_text(
            "<form class='form-login'>"
            "<input type='hidden' id='username' value='admin'>"
            "<input type='hidden' id='password' value='admin'>"
            "<input id='login-password' type='password'>"
            "</form><script src='js/login.js'></script>",
            encoding="utf-8")
        (self.root / "www/js/login.js").write_text(
            "function PageService(url){"
            "this.login=function(data){$.ajax({url:url,type:'POST',data:data});};"
            "}\n"
            "function PageView(){"
            "this.getUsername=function(){return $('#username').val();};\n"
            "this.getPassword=function(){return $('#login-password').val();};\n"
            "this.getSubmitData=function(){var ret={username:this.getUsername(),"
            "password:hex_md5(this.getPassword())};return ret;};}\n"
            "$(function(){var serviceUrl='/login/Auth',"
            "authService=new PageService(serviceUrl);});",
            encoding="utf-8")
        hints = extract_login_request_hints(self.root)
        self.assertEqual(len(hints), 1)
        hint = hints[0]
        self.assertEqual(hint["endpoint"], "/login/Auth")
        self.assertEqual(hint["method"], "POST")
        self.assertEqual(hint["credentials"],
                         {"username": "admin", "password": "admin"})
        fields = {item["name"]: item for item in hint["fields"]}
        self.assertEqual(fields["username"]["selector"], "#username")
        self.assertEqual(fields["password"]["selector"], "#login-password")
        self.assertEqual(fields["password"]["transform"], "md5")
        self.assertEqual(fields["password"]["default"], "admin")
        self.assertIn("password=21232f297a57a5a743894a0e4a801fc3",
                      hint["suggested_body"])
        briefing = build_rootfs_briefing(self.ws)
        self.assertEqual(briefing["login_request_hints"][0]["endpoint"],
                         "/login/Auth")


class TestDiscoveryAgent(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "etc").mkdir()
        (self.root / "etc/setup.lua").write_text(
            "http://linksys.com/jnap/nodes/setup/StopBlinkingNodeLed\n",
            encoding="utf-8")
        self.ws = DiscoveryWorkspace(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def test_fake_model_explores_then_emits_adapter(self):
        replies = [
            '{"tool":"list_dir","args":{"rel":"etc"},"reason":"find configs"}',
            '{"tool":"read_text","args":{"rel":"etc/setup.lua"},"reason":"read setup"}',
            '{"tool":"emit_adapter","args":{"adapter":{"name":"demo","goal":"setup",'
            '"probe":[{"name":"file_exists","kind":"file_exists","args":{"rel":"etc"}}],'
            '"actions":[{"name":"link","description":"link libs","preconditions":"qemu",'
            '"effect":"lib present","steps":[{"kind":"mkdir","args":{"rel":"usr"}}]}]}},'
            '"reason":"enough"}',
        ]
        calls = []

        def chat(config, messages, max_tokens=None):
            calls.append(messages)
            return replies.pop(0)

        agent = DiscoveryAgent({}, self.ws, max_rounds=5, chat=chat)
        result = agent.run()
        self.assertEqual(result["status"], "adapter_proposed")
        self.assertEqual(result["rounds"], 3)
        self.assertEqual(result["adapter"]["name"], "demo")
        self.assertEqual(result["trace"][0]["tool"], "list_dir")
        self.assertEqual(len(calls), 3)

    def test_invalid_adapter_gets_another_round(self):
        replies = [
            '{"tool":"emit_adapter","args":{"adapter":{"name":"x"}}}',
            '{"tool":"emit_adapter","args":{"adapter":{"name":"x","goal":"g",'
            '"probe":[{"name":"p","kind":"file_exists"}],'
            '"actions":[{"name":"a","description":"d","steps":[]}]}}}'
        ]
        agent = DiscoveryAgent({}, self.ws, max_rounds=4,
                               chat=lambda *a, **k: replies.pop(0))
        result = agent.run()
        self.assertEqual(result["status"], "adapter_proposed")
        self.assertEqual(result["rounds"], 2)
        self.assertIn("error", result["trace"][0])

    def test_validate_adapter_requires_probe_and_actions(self):
        with self.assertRaises(RuntimeAgentError):
            validate_adapter({"name": "x", "goal": "g", "probe": [], "actions": []})

    def test_validate_adapter_normalizes_http_request_path(self):
        adapter = validate_adapter({
            "name": "x", "goal": "g", "probe": [{"name": "p"}],
            "actions": [{"name": "a", "steps": [
                {"kind": "http_request",
                 "args": {"method": "POST", "path": "login_v2.cgi"}}]}]})
        self.assertEqual(
            adapter["actions"][0]["steps"][0]["args"]["path"],
            "/login_v2.cgi")

    def test_duplicate_tool_call_is_flagged(self):
        replies = [
            '{"tool":"list_dir","args":{"rel":"etc"},"reason":"x"}',
            '{"tool":"list_dir","args":{"rel":"etc"},"reason":"x"}',
            '{"tool":"emit_adapter","args":{"adapter":{"name":"x","goal":"g",'
            '"probe":[{"name":"p"}],"actions":[{"name":"a"}]}}}',
        ]
        agent = DiscoveryAgent({}, self.ws, max_rounds=5,
                               chat=lambda *a, **k: replies.pop(0))
        result = agent.run()
        self.assertEqual(result["status"], "adapter_proposed")
        self.assertIn("duplicate tool call", result["trace"][1]["result"]["error"])


if __name__ == "__main__":
    unittest.main()
