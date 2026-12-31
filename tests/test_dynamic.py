"""动态验证规则的单测：不启动 qemu、不发真实请求。"""
import hashlib
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import unittest
import urllib.parse
from unittest.mock import Mock, patch

from mango.dynamic import dynamic_rules
from mango.dynamic import dynamic_runner
from mango.dynamic import poc_build
from mango.analysis import binary_fields
from mango.tools import batch_analysis


def elf_bytes(machine=8, little=True):
    ident = b"\x7fELF" + bytes([1, 1 if little else 2, 1, 0]) + b"\x00" * 8
    return ident + b"\x02\x00" + machine.to_bytes(2, "little" if little else "big")


def chain(source_api="websGetVar", source_args=None, sink="strcpy", category="bof", via="x"):
    return {
        "source": {"api": source_api, "kind": "external_input_candidate",
                   "arguments": source_args if source_args is not None
                   else ["a1", '"list"', "&unk_4D9E0C"]},
        "sink": {"api": sink, "arguments": ["dst", "src"], "via": via,
                 "sink_category": category, "function": "callee",
                 "function_address": "0x2000"},
        "guard": "", "memory_write": {},
    }


class TestDynamicRules(unittest.TestCase):
    def test_crash_codes(self):
        self.assertTrue(dynamic_rules.is_crash_code(-11))
        self.assertTrue(dynamic_rules.is_crash_code(0x80000000))
        self.assertFalse(dynamic_rules.is_crash_code(0))
        self.assertFalse(dynamic_rules.is_crash_code(None))

    def test_signal_attribution(self):
        self.assertEqual(dynamic_rules.signal_of(
            "qemu: uncaught target signal 6 (Aborted)", None), "SIGABRT")
        self.assertEqual(dynamic_rules.signal_of("boa: caught SIGSEGV, dumping core", None),
                         "SIGSEGV")
        self.assertEqual(dynamic_rules.signal_of("", -11), "SIGSEGV")
        self.assertEqual(dynamic_rules.signal_of("", 0), "")

    def test_no_listener_is_not_no_crash(self):
        self.assertEqual(dynamic_rules.result_status(crashed=False, sent=False),
                         "no-listener")
        self.assertEqual(dynamic_rules.result_status(crashed=False, sent=True),
                         "no-crash")

    def test_auth_challenge_only_matches_login_redirect_or_denied(self):
        login = ("HTTP/1.0 302 Redirect\r\n"
                 "Location: http://192.168.0.1/login.html\r\n\r\n").encode()
        main = ("HTTP/1.0 302 Redirect\r\n"
                "Location: http://192.168.0.1/main.html\r\n\r\n").encode()
        self.assertEqual(
            dynamic_rules.auth_challenge(login.decode("latin-1"))["kind"],
            "login-redirect")
        self.assertIsNone(dynamic_rules.auth_challenge(main.decode("latin-1")))
        self.assertEqual(
            dynamic_rules.auth_challenge("HTTP/1.1 401 Unauthorized\r\n\r\n")
            ["kind"], "access-denied")
        self.assertIsNone(dynamic_rules.auth_challenge(
            "HTTP/1.1 200 OK\r\n\r\n<form action=\"login\">"))

    def test_auth_required_is_not_no_crash(self):
        rows = [{"result": {"status": "auth-required"}}]
        self.assertEqual(dynamic_rules.chain_verdict(rows),
                         "dynamic_unverified")
        summary = dynamic_rules.summarize(
            [{"verdict": "dynamic_unverified", "rows": rows}], None, False)
        self.assertEqual(summary["counts"]["auth-required"], 1)
        self.assertEqual(summary["counts"]["no-crash"], 0)
        self.assertIn("auth-required", summary["note"])

    def test_error_page_note(self):
        rows = [{"result": {"status": "no-crash", "resp": "<html><!--ERR_MSG-->"}}]
        dynamic_rules.annotate_error_page(rows)
        self.assertIn("参数名", rows[0]["result"]["note"])
        self.assertEqual(dynamic_rules.chain_verdict(rows), "dynamic_unverified")

    def test_no_http_response_is_unverified_not_no_crash(self):
        rows = [{"result": {"status": "no-crash", "http_status": None,
                            "resp": "", "resp_len": 0}}]
        self.assertEqual(dynamic_rules.chain_verdict(rows),
                         "dynamic_unverified")
        self.assertIn("HTTP", rows[0]["result"]["note"])
        acknowledged = [{"result": {"status": "no-crash", "http_status": 200,
                                    "resp": "HTTP/1.0 200 Ok\r\n\r\n",
                                    "resp_len": 19}}]
        self.assertEqual(dynamic_rules.chain_verdict(acknowledged),
                         "dynamic_no_crash")

    def test_chain_verdict_priority(self):
        self.assertEqual(dynamic_rules.chain_verdict(
            [{"result": {"status": "exec-confirmed"}},
             {"result": {"status": "no-crash"}}]), "dynamic_confirmed")
        self.assertEqual(dynamic_rules.chain_verdict(
            [{"result": {"status": "observation-confirmed"}}]),
            "dynamic_confirmed")
        self.assertEqual(dynamic_rules.chain_verdict(
            [{"result": {"status": "crash"}}]), "dynamic_crash")
        self.assertEqual(dynamic_rules.chain_verdict(
            [{"result": {"status": "no-crash"}}]), "dynamic_no_crash")
        self.assertEqual(dynamic_rules.chain_verdict(
            [{"result": {"status": "no-crash"}}], env_broken=True),
            "dynamic_unverified")

    def test_summary_keeps_no_listener_separate(self):
        summary = dynamic_rules.summarize(
            [{"verdict": "dynamic_unverified",
              "rows": [{"result": {"status": "no-listener"}}]}], None, False)
        self.assertEqual(summary["counts"]["no-listener"], 1)
        self.assertEqual(summary["counts"]["no-crash"], 0)

    def test_service_identity_failure_is_not_no_crash(self):
        rows = [{"result": {"status": "service-identity-failed"}}]
        self.assertEqual(dynamic_rules.chain_verdict(rows),
                         "dynamic_unverified")
        summary = dynamic_rules.summarize(
            [{"verdict": "dynamic_unverified", "rows": rows}], None, False)
        self.assertEqual(summary["counts"]["service-identity-failed"], 1)
        self.assertEqual(summary["counts"]["no-crash"], 0)
        self.assertIn("service-identity-failed", summary["note"])


class TestPocBuild(unittest.TestCase):
    def test_webs_get_var_param_and_goform_path(self):
        adapted = poc_build.adapt_chain(chain(), "formX", "0x1000")
        self.assertEqual(adapted["source_param"], "list")
        self.assertEqual(poc_build.channel_of(adapted), ("form", "list"))
        self.assertEqual(poc_build.guess_path("formX"), "/goform/formX")
        request = poc_build.build_requests(adapted, port=8080)[0]
        self.assertEqual(request["method"], "POST")
        self.assertEqual(request["path"], "/goform/formX")
        self.assertIn("list=", request["body"])

    def test_cookie_source_uses_header_channel(self):
        adapted = poc_build.adapt_chain(
            chain("getenv", ['"HTTP_COOKIE"']), "formX", "0x1000")
        self.assertEqual(adapted["source_param"], "HTTP_COOKIE")
        self.assertEqual(poc_build.channel_of(adapted), ("header", "Cookie"))
        request = poc_build.build_requests(adapted, port=80)[0]
        self.assertEqual(request["method"], "GET")
        self.assertIn("Cookie", request["headers"])

    def test_endpoint_mapping_uri_and_params(self):
        mappings = [{"endpoint": "setPPTPUserList", "handler": "formX",
                     "handler_address": "0x1000", "mapping_status": "found",
                     "method": "registration",
                     "evidence": {"matching_parameters": ["list"]}}]
        endpoint = poc_build.endpoint_for(mappings, "formX", "0x1000")
        self.assertEqual(endpoint["uri"], "setPPTPUserList")
        self.assertEqual(poc_build.guess_path("formX", endpoint["uri"]),
                         "/goform/setPPTPUserList")
        request = poc_build.build_requests(
            poc_build.adapt_chain(chain(), "formX"), endpoint, port=80)[0]
        self.assertEqual(request["path"], "/goform/setPPTPUserList")

    def test_command_payload_closes_quote(self):
        adapted = poc_build.adapt_chain(
            chain(sink="system", category="ci"), "formX")
        requests = poc_build.build_requests(adapted, port=80, cmd="id")
        self.assertTrue(any("'$(id)'" in request["value"] for request in requests))

    def test_exact_length_guard_emits_short_marker_payload(self):
        guarded = chain(sink="system", category="ci")
        guarded["guard"] = (
            "if (v4 && strlen(v4) == 8) { sprintf(v22, "
            "\"wpatalk ath0 'configme pin=%s clean'\", v4); }"
        )
        adapted = poc_build.adapt_chain(guarded, "formX")
        hints = poc_build.guard_hints(adapted)
        self.assertEqual(hints["exact_length"], 8)
        self.assertTrue(hints["single_quoted"])
        requests = poc_build.build_requests(
            adapted, {"uri": "/apc_client_pin.cgi"}, port=80,
            cmd="echo x>mnormal", short_marker="q7")
        first = requests[0]
        self.assertEqual(first["value"], "';:>q7;#")
        self.assertEqual(len(first["value"]), 8)
        self.assertEqual(first["short_marker"], "q7")

    def test_companion_fields_are_added_to_form_body(self):
        adapted = poc_build.adapt_chain(
            chain(sink="system", category="cmdi"), "formX")
        requests = poc_build.build_requests(
            adapted, {"uri": "/set_sta_enrollee_pin.cgi"}, port=80,
            cmd="id", companion_fields={
                "html_response_page": "index.asp",
                "reboot_type": "none",
                "list": "must-be-replaced",
            })
        parsed = urllib.parse.parse_qs(requests[0]["body"])
        self.assertEqual(parsed["html_response_page"], ["index.asp"])
        self.assertEqual(parsed["reboot_type"], ["none"])
        self.assertEqual(len(parsed["list"]), 1)
        self.assertNotEqual(parsed["list"], ["must-be-replaced"])
        self.assertEqual(requests[0]["companion_fields"],
                         ["html_response_page", "reboot_type"])

    def test_cmdi_alias_uses_command_payloads(self):
        self.assertTrue(poc_build.is_command_category("cmdi"))
        self.assertIn(";id;", poc_build.payloads("cmdi"))
        adapted = poc_build.adapt_chain(
            chain(sink="system", category="cmdi"), "formX")
        requests = poc_build.build_requests(adapted, port=80, cmd="id")
        self.assertTrue(any("'$(id)'" in request["value"] for request in requests))

    def test_guard_multi_field_condition_yields_request_param(self):
        guarded = chain("get_cgi", source_args=[], sink="strcpy")
        guarded["guard"] = (
            "if ( !strcmp(v14, \"0.0.0.0\")\n"
            "&& strncmp(v15, \"asp_temp_\", 9u)\n"
            "&& strcmp(v15, \"dmz_ipaddr\")\n"
            "&& strcmp(v15, \"wan_pptp_server_ip\")\n"
            "&& !strstr(v15, \"_dns\") )"
        )
        adapted = poc_build.adapt_chain(guarded, "set_basic_api", "0x41b6b0")
        self.assertEqual(adapted["source_param"], "dmz_ipaddr")
        self.assertNotIn("asp_temp_", poc_build.guard_field_candidates(guarded["guard"]))
        self.assertNotIn("_dns", poc_build.guard_field_candidates(guarded["guard"]))

    def test_guard_delimited_payload_and_sibling_fields(self):
        base = {
            "source": {"api": "websGetVar", "kind": "external_input_candidate",
                       "arguments": ["a1", '"startIp"', "(int)unk"]},
            "sink": {"api": "sprintf", "arguments": [
                "v6", '"%s.%s.%s.%s"', "v10", "v11", "v12", '"0"'],
                "via": "v10", "sink_category": "fmt"},
            "guard": (
                "if (!*s || !*v2) return 1; "
                'if (sscanf(s, "%[^.].%[^.].%[^.].%s", v10, v11, v12, '
                '&v12[8]) != 4 || sscanf(v2, "%[^.].%[^.].%[^.].%s", '
                '&v12[16], &v12[24], &v12[32], v13) != 4) return 1; '
                'sprintf(v6, "%s.%s.%s.%s", v10, v11, v12, "0");'),
        }
        sibling = {
            "source": {"api": "websGetVar", "kind": "external_input_candidate",
                       "arguments": ["a1", '"endIp"', "(int)unk"]},
            "sink": base["sink"], "guard": base["guard"],
        }
        fields = poc_build.function_request_fields([base, sibling, base])
        self.assertEqual(fields, ["startIp", "endIp"])
        adapted = poc_build.adapt_chain(
            base, "formSetPPTPServer", "0x478690", function_fields=fields)
        hints = poc_build.guard_hints(adapted)
        self.assertEqual(hints["delimited"]["segments"], 4)
        self.assertEqual(hints["delimited"]["separator"], ".")
        requests = poc_build.build_requests(
            adapted, {"uri": "/goform/SetPptpServerCfg"}, port=80)
        self.assertEqual([len(item["value"]) for item in requests],
                         [64, 200, 512, 1024, 2048])
        first = requests[0]
        parts = first["value"].split(".")
        self.assertEqual(len(parts), 4)
        self.assertEqual(max(len(part) for part in parts), 58)
        parsed = urllib.parse.parse_qs(first["body"])
        self.assertEqual(parsed["startIp"], [first["value"]])
        self.assertEqual(parsed["endIp"], ["1.1.1.1"])
        self.assertEqual(first["companion_fields"], ["endIp"])

    def test_sprintf_format_is_not_a_delimited_guard(self):
        chain = {}
        chain["guard"] = (
            'sprintf(v6, "%s.%s.%s.%s", v10, v11, v12, "0");')
        self.assertIsNone(poc_build.guard_hints(chain)["delimited"])

    def test_delimited_sscanf_cr_escape_is_carriage_return(self):
        guard = ('sscanf(v, "%[^\\r]\\r%[0-9a-fA-F:]\\r%s", a, b, c) == 3; '
                 'sprintf(v6, "%s;%s;0", a, b);')
        hints = poc_build.guard_hints({"guard": guard, "sink": None})
        self.assertEqual(hints["delimited"]["separator"], "\r")
        self.assertEqual(hints["delimited"]["segments"], 3)

    def test_caller_field_names_filters_sensitive_and_primary(self):
        names = binary_fields.caller_field_names(
            ["bindnum", "list", "0", "dhcps.Staticnum",
             "userPass", "set static num sucess!", "bindnum"],
            primary="list")
        self.assertEqual(names, ["bindnum"])

    @unittest.skipUnless(os.environ.get("MANGO_AC20_BINARY"),
                         "set MANGO_AC20_BINARY to run the MIPS harvester check")
    def test_mips_caller_field_harvest_finds_bindnum(self):
        names = binary_fields.extract_caller_fields(
            os.environ["MANGO_AC20_BINARY"], 0x48EA68, primary="list")
        self.assertIn("bindnum", names)

    def test_format_controlled_sprintf_appends_format_string_payloads(self):
        fmt_chain = chain(source_args=["a1", '"wifi_chkHz"', '"0"'],
                          sink="sprintf")
        fmt_chain["sink"].update({
            "arguments": ["v7", "Var", "v16", "v17"], "argument_index": 1})
        adapted = poc_build.adapt_chain(
            fmt_chain, "fromSetWirelessRepeat", "0x45d628")
        self.assertTrue(poc_build.source_is_format_argument(adapted))
        requests = poc_build.build_requests(
            adapted, {"uri": "WifiExtraSet", "params": []}, port=80)
        values = [request["value"] for request in requests]
        self.assertEqual(values[:5], ["A" * 64, "A" * 200, "A" * 512,
                                      "A" * 1024, "A" * 2048])
        self.assertIn("%s" * 32, values)
        self.assertIn("%08x." * 32, values)

    def test_sprintf_value_argument_does_not_add_format_payloads(self):
        value_chain = chain(source_args=["a1", '"wl_mode"', '"0"'],
                            sink="sprintf")
        value_chain["sink"].update({
            "arguments": ["a1", "v7", "Var"], "argument_index": 2})
        adapted = poc_build.adapt_chain(
            value_chain, "fromSetWirelessRepeat", "0x45d628")
        self.assertFalse(poc_build.source_is_format_argument(adapted))
        requests = poc_build.build_requests(
            adapted, {"uri": "WifiExtraSet", "params": []}, port=80)
        self.assertNotIn("%s" * 32, [request["value"] for request in requests])

    def test_caller_endpoint_requires_exact_registration_candidate(self):
        helper = chain(source_args=["(int)a1", '"list"', "(int)&unk"],
                       sink="strcpy")
        helper["source"]["location"] = {
            "function": "fromSetIpMacBind", "function_address": "0x48ea68"}
        mappings = [{
            "endpoint": "SetIpMacBind", "handler": "fromSetIpMacBind",
            "handler_address": None, "method": "registration",
            "mapping_status": "candidate"}]
        endpoint = poc_build.caller_endpoint_for(mappings, helper)
        self.assertEqual(endpoint["uri"], "SetIpMacBind")
        self.assertEqual(endpoint["caller"], "fromSetIpMacBind")
        mappings[0]["mapping_status"] = "guessed"
        self.assertEqual(poc_build.caller_endpoint_for(mappings, helper), {})
        mappings[0]["mapping_status"] = "candidate"
        mappings[0]["handler"] = "otherHandler"
        self.assertEqual(poc_build.caller_endpoint_for(mappings, helper), {})

    def test_helper_source_param_reads_caller_location_arguments(self):
        helper = chain(source_args=[], sink="strcpy")
        helper["source"]["kind"] = "external_input_candidate"
        helper["source"]["arguments"] = None
        helper["source"]["location"] = {
            "function": "fromSetIpMacBind",
            "function_address": "0x48ea68",
            "arguments": ["(int)a1", '"list"', "(int)&unk_4DC3AC"]}
        self.assertEqual(poc_build.infer_source_param(helper), "list")
        self.assertIn("list", poc_build.function_request_fields([helper]))

    def test_helper_tokens_and_page_fields_add_time_precondition(self):
        guarded = chain("websGetVar", source_args=[], sink="strcpy")
        guarded["source"]["source_param"] = "deviceId"
        guarded["guard"] = (
            'if (*v19) set_device_name(v19, Var); '
            'if (!compare_parentcontrol_time(a1)) { '
            's = malloc(0x254u); strcpy(s + 2, Var); }')
        adapted = poc_build.adapt_chain(
            guarded, "saveParentControlInfo", "0x475860",
            function_fields=["deviceName", "deviceId"],
            page_fields=["deviceId", "deviceName", "enable", "time",
                         "url_enable", "urls", "day", "limit_type"])
        hints = poc_build.guard_hints(adapted)
        self.assertIn("time", hints["helper_tokens"])
        requests = poc_build.build_requests(
            adapted, {"uri": "saveParentControlInfo"}, port=80)
        parsed = urllib.parse.parse_qs(requests[0]["body"])
        self.assertEqual(parsed["time"], ["00:00-00:01"])
        self.assertEqual(parsed["deviceId"], [requests[0]["value"]])
        self.assertNotIn("enable", parsed)
        self.assertEqual(requests[0]["companion_fields"], ["time"])

    def test_sscanf_sibling_hint_and_safe_page_fields_shape_payload(self):
        parser = chain(source_args=["a1", '"timeZone"', '"0"'],
                       sink="sscanf")
        parser["source"]["location"] = {"function_address": "0x441f30"}
        parser["sink"].update({
            "arguments": ["Var + 1", '"%[^:]:%s"', "v8", "v9"],
            "function": "sub_441F30",
            "function_address": "0x441f30",
        })
        sink = chain(source_args=["a1", '"timeZone"', '"0"'],
                     sink="strcpy", via="v9")
        sink["source"]["location"] = {"function_address": "0x441f30"}
        sink["sink"].update({
            "arguments": ["(char *)&v7", "v9"],
            "function": "sub_441F30",
            "function_address": "0x441f30",
        })
        sink["guard"] = (
            "if ( *Var )\nif ( Var != (const char *)-1 )\n"
            "if ( v2 == 2 )\nif ( *Var == 45 )\nelse")
        hints = poc_build.sscanf_hints_by_function([parser, sink])
        self.assertEqual(hints["0x441f30"]["separator"], ":")
        self.assertEqual(hints["0x441f30"]["segments"], 2)
        adapted = poc_build.adapt_chain(
            sink, "form_fast_setting_wifi_set", "0x442148",
            function_fields=["timeZone"],
            page_fields=["ssid", "wrlPassword", "power", "timeZone",
                         "loginPwd"],
            sscanf_hint=hints["0x441f30"])
        requests = poc_build.build_requests(
            adapted, {"uri": "fast_setting_wifi_set", "params": []},
            port=80, host="192.168.0.1")
        self.assertGreaterEqual(len(requests), 2)
        fields = urllib.parse.parse_qs(requests[0]["body"])
        self.assertTrue(fields["ssid"][0])
        self.assertNotIn("wrlPassword", fields)
        self.assertNotIn("loginPwd", fields)
        value = fields["timeZone"][0]
        self.assertTrue(value.startswith("-"))
        self.assertIn(":", value)

    def test_page_params_take_precedence_over_guard_candidates(self):
        guarded = chain("get_cgi", source_args=[], sink="strcpy")
        guarded["guard"] = (
            "if (!strcmp(v15, \"dmz_ipaddr\") && "
            "!strcmp(v15, \"wan_pptp_server_ip\"))"
        )
        adapted = poc_build.adapt_chain(
            guarded, "formX", page_params=["hostname"])
        self.assertEqual(adapted["source_param"], "hostname")

    def test_render_http_is_plain_text(self):
        request = poc_build.control_request(port=80)
        raw = poc_build.render_http(request)
        self.assertTrue(raw.startswith(b"GET / HTTP/1.1\r\n"))


class FakeSession:
    port = 8080
    start_ok = True
    control = "no-crash"
    effect = None

    def __init__(self, runtime, port=80, ready_timeout=8.0, log=None,
                 host="127.0.0.1", bootstrap_path=None):
        self.port = port
        self.host = host
        self.bootstrap_path = bootstrap_path
        self.seen = []
        FakeSession.last = self
        self.log = log or (lambda *args: None)

    def start(self):
        return self.start_ok

    def stop(self):
        pass

    def request(self, request, timeout=8.0):
        self.seen.append(request)
        if request["path"] == "/":
            return {"status": self.control, "exit": None, "signal": ""}
        if self.effect:
            Path(self.effect).write_text("pwned", encoding="utf-8")
        return {"status": "no-crash", "exit": 0, "signal": "", "resp": "OK"}


class ExternalChainSession:
    instances = []

    def __init__(self, runtime, port=80, ready_timeout=8.0, log=None,
                 host="127.0.0.1", bootstrap_path=None,
                 external_service=False, child_signal_monitor=False,
                 identity_verifier=None, identity_gate=False,
                 capture_log=None):
        self.runtime = runtime
        self.port = port
        self.host = host
        self.external_service = external_service
        self.seen = []
        self.stopped = False
        self.identity_verifier = identity_verifier
        self.identity_gate = identity_gate
        self.capture_log = capture_log
        ExternalChainSession.instances.append(self)

    def start(self):
        return True

    def stop(self):
        self.stopped = True

    def request(self, request, timeout=8.0):
        self.seen.append(request)
        path = request.get("path")
        if path == "/":
            return {"status": "no-crash", "exit": 0, "signal": "",
                    "resp": "", "resp_len": 0}
        if path == "/crash":
            return {"status": "crash", "exit": -11, "signal": "SIGSEGV",
                    "child_crash": True, "resp": "", "resp_len": 0}
        return {"status": "no-crash", "exit": 0, "signal": "",
                "resp": "OK", "resp_len": 2}


class TestRunner(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.folder = Path(self.tmp.name)
        self.binary = self.folder / "httpd"
        self.binary.write_bytes(elf_bytes(machine=8, little=True))
        self.digest = hashlib.sha256(self.binary.read_bytes()).hexdigest()

    def tearDown(self):
        self.tmp.cleanup()

    def report(self, sha=None, chain_value=None, queue=True):
        data = {
            "schema": "firmware-study/1",
            "binary": str(self.binary),
            "binary_sha256": sha or self.digest,
            "function": "formX", "address": "0x1000",
            "flow": {"chains": [chain_value or chain()]},
            "endpoints": [{"endpoint": "setPPTPUserList", "handler": "formX",
                           "handler_address": "0x1000", "mapping_status": "found",
                           "method": "registration", "evidence": {}}],
            "keep": {"chains": [{"chain_index": 0, "decision": "keep"}]},
            "reviews": [{"chain_index": 0, "review": {"status": "weak"}}],
        }
        if queue:
            data["dynamic_queue"] = [{"function": "formX", "address": "0x1000",
                                      "chain_index": 0, "source": "websGetVar",
                                      "sink": "strcpy", "via": "x"}]
        return data

    def runtime(self):
        return {"label": "fake", "prefix": [], "exe": "/bin/true", "env": {}, "cwd": "."}

    def _two_chain_external_run(self, first_api, *, chain_restart=None,
                                control_request=None, capture_log=None):
        report = self.report()
        report["flow"]["chains"] = [
            chain(source_api=first_api), chain(source_api="ok")]
        report["dynamic_queue"] = [
            {"function": "formX", "address": "0x1000", "chain_index": 0,
             "source": "websGetVar", "sink": "strcpy", "via": "x"},
            {"function": "formX", "address": "0x1000", "chain_index": 1,
             "source": "websGetVar", "sink": "strcpy", "via": "x"},
        ]
        report["keep"]["chains"] = [
            {"chain_index": 0, "decision": "keep"},
            {"chain_index": 1, "decision": "keep"},
        ]
        ExternalChainSession.instances = []

        def fake_build(adapted, endpoint=None, **kwargs):
            path = ("/crash" if adapted.get("source_api") == "crash"
                    else "/ok")
            return [{
                "method": "GET", "path": path, "host": "127.0.0.1",
                "port": 80, "param": "x", "value": "1",
                "function": adapted.get("function"),
            }]

        with patch.object(dynamic_runner, "find_runtime",
                          return_value=self.runtime()), \
                patch.object(dynamic_runner, "ServiceSession",
                             ExternalChainSession), \
                patch.object(dynamic_runner.poc_build, "build_requests",
                             side_effect=fake_build), \
                patch.object(dynamic_runner, "_port_open", return_value=True):
            result = dynamic_runner.run_queue(
                report, str(self.binary), external_service=True,
                chain_restart=chain_restart,
                control_request=control_request, capture_log=capture_log,
                log=lambda *_: None)
        return result

    def test_capture_log_is_forwarded_to_service_session(self):
        result = self._two_chain_external_run(
            "ok", capture_log="/tmp/httpd-service.log")
        self.assertEqual(result["results"][0]["verdict"],
                         "dynamic_no_crash")
        self.assertEqual(len(ExternalChainSession.instances), 1)
        self.assertEqual(
            ExternalChainSession.instances[0].capture_log,
            "/tmp/httpd-service.log")

    def test_external_chain_restart_after_crash_before_next_chain(self):
        calls = []

        def restart(*, before_chain_index=None, function=None):
            calls.append((before_chain_index, function))
            return {"ok": True, "status": "executed"}

        result = self._two_chain_external_run(
            "crash", chain_restart=restart)
        self.assertEqual(calls, [(1, "formX")])
        self.assertEqual(
            [item["verdict"] for item in result["results"]],
            ["dynamic_crash", "dynamic_no_crash"])
        self.assertEqual(len(ExternalChainSession.instances), 2)
        self.assertEqual(
            [request["path"] for request in
             ExternalChainSession.instances[0].seen],
            ["/", "/crash"])
        self.assertEqual(
            [request["path"] for request in
             ExternalChainSession.instances[1].seen],
            ["/ok"])
        self.assertEqual(
            result["chain_service_restarts"][0]["before_chain_index"], 1)
        self.assertEqual(
            result["chain_service_restarts"][0]["status"], "executed")
        self.assertTrue(ExternalChainSession.instances[0].stopped)

    def test_external_chain_restart_not_called_without_crash(self):
        calls = []

        def restart(*, before_chain_index=None, function=None):
            calls.append((before_chain_index, function))
            return {"ok": True, "status": "executed"}

        result = self._two_chain_external_run(
            "ok", chain_restart=restart)
        self.assertEqual(calls, [])
        self.assertEqual(len(ExternalChainSession.instances), 1)
        self.assertEqual(
            [item["verdict"] for item in result["results"]],
            ["dynamic_no_crash", "dynamic_no_crash"])
        self.assertNotIn("chain_service_restarts", result)

    def test_external_control_request_override_uses_accepted_get(self):
        control = {
            "method": "GET", "path": "/login.cgi",
            "headers": {"Authorization": "Basic YWRtaW46YWRtaW4="},
        }
        result = self._two_chain_external_run(
            "ok", control_request=control)
        first = ExternalChainSession.instances[0].seen[0]
        self.assertEqual(first["method"], "GET")
        self.assertEqual(first["path"], "/login.cgi")
        self.assertEqual(first["host"], "127.0.0.1")
        self.assertEqual(first["port"], 80)
        self.assertEqual(
            first["headers"].get("Authorization"),
            "Basic YWRtaW46YWRtaW4=")
        self.assertEqual(result["control"]["status"], "no-crash")
        self.assertEqual(
            result["measurements"]["control_request"],
            {"method": "GET", "path": "/login.cgi"})

    def test_dry_run_generates_poc_without_execution(self):
        with patch.object(dynamic_runner, "find_runtime", return_value=self.runtime()):
            result = dynamic_runner.run_queue(
                self.report(), str(self.binary), dry_run=True, log=lambda *_: None)
        rows = result["results"][0]["rows"]
        self.assertTrue(rows)
        self.assertTrue(all(row["result"]["status"] == "not-run" for row in rows))
        self.assertEqual(result["verdicts"]["dynamic_unverified"], 1)

    def test_control_crash_marks_everything_unverified(self):
        with patch.object(dynamic_runner, "find_runtime", return_value=self.runtime()), \
                patch.object(dynamic_runner, "ServiceSession", FakeSession):
            FakeSession.start_ok, FakeSession.control = True, "crash"
            result = dynamic_runner.run_queue(
                self.report(), str(self.binary), log=lambda *_: None)
        self.assertTrue(result["env_broken"])
        rows = result["results"][0]["rows"]
        self.assertTrue(all(row["result"]["status"] == "env-broken" for row in rows))
        self.assertEqual(result["results"][0]["verdict"], "dynamic_unverified")

    def test_no_listener_does_not_become_no_crash(self):
        with patch.object(dynamic_runner, "find_runtime", return_value=self.runtime()), \
                patch.object(dynamic_runner, "ServiceSession", FakeSession), \
                patch.object(dynamic_runner, "run_request",
                             return_value={"status": "no-listener"}):
            FakeSession.start_ok, FakeSession.control = False, "no-crash"
            result = dynamic_runner.run_queue(
                self.report(), str(self.binary), log=lambda *_: None)
        rows = result["results"][0]["rows"]
        self.assertTrue(all(row["result"]["status"] == "no-listener" for row in rows))
        self.assertEqual(result["results"][0]["verdict"], "dynamic_unverified")

    def test_pre_request_sequence_runs_before_payload(self):
        row_chain = chain()
        row_chain["source"]["source_param"] = "wanMTU"
        seq = {"schema": "mango-dynamic-pre-request/1", "steps": [
            {"method": "POST", "path": "/goform/setcfm",
             "fields": {"save": "1", "name0": "{{source_param}}",
                        "value0": "{{value}}"}}]}
        with patch.object(dynamic_runner, "find_runtime", return_value=self.runtime()), \
                patch.object(dynamic_runner, "ServiceSession", FakeSession):
            FakeSession.start_ok, FakeSession.control, FakeSession.effect = True, "no-crash", None
            result = dynamic_runner.run_queue(
                self.report(chain_value=row_chain), str(self.binary),
                pre_requests=seq, max_payloads=1, log=lambda *_: None)
        row = result["results"][0]["rows"][0]
        self.assertEqual(row["result"]["status"], "no-crash")
        pre = row["pre_requests"][0]
        self.assertEqual(pre["req"]["method"], "POST")
        self.assertEqual(pre["req"]["path"], "/goform/setcfm")
        self.assertIn("name0=wanMTU", pre["req"]["body"])
        self.assertIn("value0=", pre["req"]["body"])
        self.assertEqual(result["measurements"]["pre_requests"]["steps"][0]["path"],
                         "/goform/setcfm")

    def test_chain_scoped_pre_request_runs_once_per_chain(self):
        seq = {"schema": "mango-dynamic-pre-request/1", "scope": "chain",
               "steps": [{"method": "POST", "path": "/login/Auth",
                          "body": "username=admin&password=x"}]}
        with patch.object(dynamic_runner, "find_runtime", return_value=self.runtime()), \
                patch.object(dynamic_runner, "ServiceSession", FakeSession):
            FakeSession.start_ok, FakeSession.control, FakeSession.effect = True, "no-crash", None
            result = dynamic_runner.run_queue(
                self.report(), str(self.binary), pre_requests=seq,
                max_payloads=3, log=lambda *_: None)
        rows = result["results"][0]["rows"]
        self.assertEqual([len(row.get("pre_requests") or []) for row in rows],
                         [1, 0, 0])
        self.assertEqual(sum(1 for request in FakeSession.last.seen
                             if request.get("path") == "/login/Auth"), 1)
        self.assertEqual(result["measurements"]["pre_request_scope"], "chain")

    def test_default_pre_request_scope_runs_before_each_payload(self):
        seq = {"schema": "mango-dynamic-pre-request/1",
               "steps": [{"method": "POST", "path": "/precondition",
                          "body": "value={{value}}"}]}
        with patch.object(dynamic_runner, "find_runtime", return_value=self.runtime()), \
                patch.object(dynamic_runner, "ServiceSession", FakeSession):
            FakeSession.start_ok, FakeSession.control, FakeSession.effect = True, "no-crash", None
            result = dynamic_runner.run_queue(
                self.report(), str(self.binary), pre_requests=seq,
                max_payloads=2, log=lambda *_: None)
        rows = result["results"][0]["rows"]
        self.assertEqual([len(row.get("pre_requests") or []) for row in rows],
                         [1, 1])
        self.assertEqual(sum(1 for request in FakeSession.last.seen
                             if request.get("path") == "/precondition"), 2)

    def test_executable_recipe_overrides_request_and_runs_own_pre_request(self):
        report = self.report()
        report["dynamic_queue"][0]["source_param"] = "list"
        recipe = {
            "id": "test-recipe", "cves": [],
            "match": {"handler": "formX", "source_param": "list", "sink": "strcpy"},
            "request": {
                "method": "POST", "target": "/goform/recipe-target",
                "executable": True, "auth": "admin:1234",
                "pre_requests": [{
                    "method": "POST", "path": "/goform/setcfm",
                    "fields": {"save": "1", "name0": "{{source_param}}",
                               "value0": "{{value}}"}}],
            },
        }
        with patch.object(dynamic_runner, "find_runtime", return_value=self.runtime()), \
                patch.object(dynamic_runner, "ServiceSession", FakeSession):
            FakeSession.start_ok, FakeSession.control, FakeSession.effect = True, "no-crash", None
            before = dynamic_runner.run_queue(
                report, str(self.binary), max_payloads=1, log=lambda *_: None)
            before_requests = list(FakeSession.last.seen)
            after = dynamic_runner.run_queue(
                report, str(self.binary), max_payloads=1, use_recipes=True,
                recipes=[recipe], log=lambda *_: None)
            after_requests = list(FakeSession.last.seen)
        self.assertEqual(before["results"][0]["recipe_id"], None)
        self.assertEqual(before_requests[1]["path"], "/goform/setPPTPUserList")
        self.assertEqual(after["results"][0]["recipe_id"], "test-recipe")
        self.assertEqual(after["results"][0]["request_source"], "recipe")
        self.assertEqual(after["results"][0]["endpoint"], "/goform/recipe-target")
        row = after["results"][0]["rows"][0]
        self.assertEqual(row["req"]["path"], "/goform/recipe-target")
        self.assertIn("list=", row["req"]["body"])
        self.assertEqual(row["pre_requests"][0]["req"]["path"], "/goform/setcfm")
        self.assertIn("name0=list", row["pre_requests"][0]["req"]["body"])
        self.assertIn("Authorization", row["req"]["headers"])
        self.assertEqual([req["path"] for req in after_requests[:3]],
                         ["/", "/goform/setcfm", "/goform/recipe-target"])

    def test_raw_http_recipe_takes_precedence_for_soap_chain(self):
        report = self.report()
        report["function"] = "soapcgi_main"
        report["address"] = "0x40e83c"
        report["flow"]["chains"] = [chain() for _ in range(5)]
        report["flow"]["chains"][4] = chain(
            source_api="getenv", source_args=['"REQUEST_URI"'],
            sink="system", category="ci")
        report["dynamic_queue"] = [{
            "function": "soapcgi_main", "address": "0x40e83c",
            "chain_index": 4, "source": "getenv",
            "source_param": "REQUEST_URI", "sink": "system"}]
        result = dynamic_runner.run_queue(
            report, str(self.binary), dry_run=True, max_payloads=1,
            use_recipes=True, log=lambda *_: None)
        item = result["results"][0]
        self.assertEqual(item["recipe_id"], "dir816l-206-soap-service-cmd")
        self.assertEqual(item["request_source"], "recipe")
        request = item["rows"][0]["req"]
        self.assertEqual(request["method"], "POST")
        self.assertIn("MANGO_PWNED", request["path"])
        self.assertEqual(request["port"], 49152)
        self.assertIn("Envelope", request["body"])

    def test_recipe_webaccess_auth_flow_computes_hmac_digest(self):
        from mango.dynamic import trigger_recipes

        class AuthSession:
            host = "192.168.0.1"
            cookie = ""

            def __init__(self):
                self.seen = []

            def request(self, request, timeout=8.0):
                self.seen.append(request)
                if request["method"] == "GET":
                    body = '{"status":"ok","uid":"u123","challenge":"c456"}'
                else:
                    body = '{"status":"ok","id":"admin","key":"u123"}'
                return {"status": "no-crash",
                        "resp": "HTTP/1.1 200 OK\r\n\r\n" + body,
                        "resp_len": len(body) + 19}

        session = AuthSession()
        item = {"function": "scandir_main", "chain_index": 0,
                "source_param": "", "sink": "strcat"}
        records = dynamic_runner._prepare_auth_flows(
            session, [{"queue": item}], trigger_recipes.load_recipes(),
            trigger_recipes, 5.0, log=lambda *_: None)
        self.assertTrue(records and records[0]["ok"])
        self.assertEqual(session.cookie, "uid=u123")
        self.assertEqual([r["method"] for r in session.seen], ["GET", "POST"])
        import hmac
        expected = hmac.new(b"", b"adminc456", hashlib.md5).hexdigest()
        self.assertIn("password=" + expected, session.seen[1]["body"])
        self.assertEqual(session.seen[1]["headers"]["Cookie"], "uid=u123")

    def test_response_json_accepts_chunked_http_body(self):
        body = '{"status":"ok","uid":"u123","challenge":"c456"}\n'
        resp = ("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                + format(len(body), "x") + "\r\n" + body + "\r\n0\r\n\r\n")
        doc = dynamic_runner._response_json(resp)
        self.assertEqual(doc["uid"], "u123")
        self.assertEqual(doc["challenge"], "c456")

    def test_lua_recipe_selected_by_queue_and_keeps_lua_protocol(self):
        report = self.report()
        report["function"] = "setup.stopBlinkingNodeLed"
        report["address"] = "0x1234"
        report["flow"]["chains"] = [chain(sink="os.execute", category="ci")]
        report["dynamic_queue"] = [{
            "function": "setup.stopBlinkingNodeLed", "address": "0x1234",
            "chain_index": 0, "source_param": "delayTimer", "sink": "os.execute"}]
        result = dynamic_runner.run_queue(
            report, str(self.binary), dry_run=True, max_payloads=1,
            use_recipes=True, log=lambda *_: None)
        item = result["results"][0]
        self.assertEqual(item["recipe_id"], "linksys-ln1400-lua-delaytimer")
        request = item["rows"][0]["req"]
        self.assertEqual(request["protocol"], "lua")
        self.assertEqual(request["method"], "lua_call")
        self.assertTrue(request["path"].startswith("lua:///"))

    def test_pre_request_failure_blocks_trigger_and_marks_unverified(self):
        class SetupCrash(FakeSession):
            def request(self, request, timeout=8.0):
                self.seen.append(request)
                if request["path"] == "/":
                    return {"status": "no-crash", "exit": 0, "signal": ""}
                return {"status": "crash", "signal": "SIGSEGV", "exit": -11}

        seq = {"steps": [{"method": "POST", "path": "/goform/setcfm",
                          "body": "save=1&name0=wans.flag&value0=2"}]}
        with patch.object(dynamic_runner, "find_runtime", return_value=self.runtime()), \
                patch.object(dynamic_runner, "ServiceSession", SetupCrash):
            SetupCrash.start_ok, SetupCrash.control = True, "no-crash"
            result = dynamic_runner.run_queue(
                self.report(), str(self.binary), pre_requests=seq,
                max_payloads=1, log=lambda *_: None)
        row = result["results"][0]["rows"][0]
        self.assertEqual(row["result"]["status"], "env-broken")
        self.assertEqual(row["pre_requests"][0]["result"]["status"], "crash")
        self.assertEqual(result["results"][0]["verdict"], "dynamic_unverified")
        self.assertEqual(sum(1 for r in SetupCrash.last.seen
                             if r["path"] != "/"), 1)

    def test_auth_required_pre_request_continues_to_next_login_step(self):
        class ChallengeSession(FakeSession):
            logins = 0

            def request(self, request, timeout=8.0):
                self.seen.append(request)
                if request["path"] == "/":
                    return {"status": "no-crash", "exit": None, "signal": ""}
                if request["path"] == "/login/Auth":
                    ChallengeSession.logins += 1
                    return {"status": ("auth-required"
                                       if ChallengeSession.logins == 1
                                       else "no-crash"),
                            "exit": 0, "signal": "", "resp": "OK"}
                return {"status": "no-crash", "exit": 0, "signal": "",
                        "resp": "OK"}

        seq = {"steps": [
            {"method": "POST", "path": "/login/Auth",
             "body": "username=admin&password=x"},
            {"method": "POST", "path": "/login/Auth",
             "body": "username=admin&password=x"},
        ]}
        with patch.object(dynamic_runner, "find_runtime",
                          return_value=self.runtime()), \
                patch.object(dynamic_runner, "ServiceSession",
                             ChallengeSession):
            ChallengeSession.start_ok = True
            ChallengeSession.control = "no-crash"
            result = dynamic_runner.run_queue(
                self.report(), str(self.binary), pre_requests=seq,
                max_payloads=1, log=lambda *_: None)
        row = result["results"][0]["rows"][0]
        self.assertEqual(row["result"]["status"], "no-crash")
        self.assertEqual([item["result"]["status"]
                          for item in row["pre_requests"]],
                         ["auth-required", "no-crash"])

    def test_effect_file_confirms_command_execution(self):
        effect = self.folder / "pwned"
        with patch.object(dynamic_runner, "find_runtime", return_value=self.runtime()), \
                patch.object(dynamic_runner, "ServiceSession", FakeSession):
            FakeSession.start_ok, FakeSession.control, FakeSession.effect = True, "no-crash", str(effect)
            result = dynamic_runner.run_queue(
                self.report(chain_value=chain(sink="system", category="ci")),
                str(self.binary), cmd="id", check=str(effect), log=lambda *_: None)
        item = result["results"][0]
        self.assertEqual(item["verdict"], "dynamic_confirmed")
        self.assertEqual(item["rows"][-1]["result"]["status"], "exec-confirmed")
        self.assertEqual(item["rows"][-1]["result"]["effect"], "pwned")

    def test_exact_length_payload_uses_short_marker_search(self):
        effect = self.folder / "q7"
        guarded = chain(sink="system", category="ci")
        guarded["guard"] = (
            "if (v4 && strlen(v4) == 8) { sprintf(v22, "
            "\"wpatalk ath0 'configme pin=%s clean'\", v4); }"
        )
        with patch.object(dynamic_runner, "find_runtime", return_value=self.runtime()), \
                patch.object(dynamic_runner, "ServiceSession", FakeSession):
            FakeSession.start_ok, FakeSession.control, FakeSession.effect = True, "no-crash", str(effect)
            result = dynamic_runner.run_queue(
                self.report(chain_value=guarded), str(self.binary),
                rootfs=str(self.folder), cmd="id", check="mnormal12345",
                check_search=True, short_check="q7", log=lambda *_: None)
        item = result["results"][0]
        row = item["rows"][-1]
        self.assertEqual(item["verdict"], "dynamic_confirmed")
        self.assertEqual(row["result"]["status"], "exec-confirmed")
        self.assertEqual(row["result"]["effect"], "pwned")
        self.assertEqual(row["req"]["short_marker"], "q7")
        self.assertEqual(len(row["req"]["value"]), 8)
        self.assertEqual(result["measurements"]["short_check"], "q7")

    def test_cmdi_sink_category_is_executable(self):
        effect = self.folder / "pwned_cmdi"
        with patch.object(dynamic_runner, "find_runtime", return_value=self.runtime()), \
                patch.object(dynamic_runner, "ServiceSession", FakeSession):
            FakeSession.start_ok, FakeSession.control, FakeSession.effect = True, "no-crash", str(effect)
            result = dynamic_runner.run_queue(
                self.report(chain_value=chain(sink="system", category="cmdi")),
                str(self.binary), cmd="id", check=str(effect), log=lambda *_: None)
        item = result["results"][0]
        self.assertEqual(item["verdict"], "dynamic_confirmed")
        self.assertEqual(item["rows"][-1]["result"]["status"], "exec-confirmed")
        self.assertEqual(item["rows"][-1]["result"]["effect"], "pwned")

    def test_dynamic_request_merges_static_form_companions(self):
        (self.folder / "www").mkdir()
        (self.folder / "www/do_wps.asp").write_text(
            '<form method="post" action="set_sta_enrollee_pin.cgi">'
            '<input type="hidden" name="html_response_page" value="do_wps_save.asp">'
            '<input type="hidden" name="reboot_type" value="none">'
            '<input type="text" name="wps_sta_enrollee_pin">'
            '</form>', encoding="utf-8")
        report = self.report(chain_value=chain(
            source_api="get_cgi", source_args=['"wps_sta_enrollee_pin"'],
            sink="system", category="cmdi"))
        report["endpoints"] = [{
            "endpoint": "set_sta_enrollee_pin.cgi", "handler": "formX",
            "handler_address": "0x1000", "mapping_status": "found",
            "method": "registration",
            "evidence": {"matching_parameters": ["wps_sta_enrollee_pin"]},
        }]
        report["dynamic_queue"][0].update({
            "source": "get_cgi", "source_param": "wps_sta_enrollee_pin",
            "sink": "system"})
        with patch.object(dynamic_runner, "find_runtime",
                          return_value=self.runtime()):
            result = dynamic_runner.run_queue(
                report, str(self.binary), rootfs=str(self.folder),
                cmd="touch marker", dry_run=True, log=lambda *_: None)
        request = result["results"][0]["rows"][0]["req"]
        parsed = urllib.parse.parse_qs(request["body"])
        self.assertEqual(parsed["html_response_page"], ["do_wps_save.asp"])
        self.assertEqual(parsed["reboot_type"], ["none"])
        self.assertIn("wps_sta_enrollee_pin", parsed)
        self.assertEqual(request["companion_fields"],
                         ["html_response_page", "reboot_type"])

    def test_check_search_finds_marker_in_unknown_cwd(self):
        effect = self.folder / "www" / "m1234567890"
        effect.parent.mkdir()
        with patch.object(dynamic_runner, "find_runtime", return_value=self.runtime()), \
                patch.object(dynamic_runner, "ServiceSession", FakeSession):
            FakeSession.start_ok, FakeSession.control, FakeSession.effect = True, "no-crash", str(effect)
            result = dynamic_runner.run_queue(
                self.report(chain_value=chain(sink="system", category="ci")),
                str(self.binary), rootfs=str(self.folder),
                cmd="touch m1234567890", check="m1234567890",
                check_search=True, log=lambda *_: None)
        item = result["results"][0]
        self.assertEqual(item["verdict"], "dynamic_confirmed")
        self.assertEqual(item["rows"][-1]["result"]["status"], "exec-confirmed")
        self.assertEqual(item["rows"][-1]["result"]["effect"], "pwned")
        self.assertTrue(result["measurements"]["check_search"])

    def test_check_search_rejects_path_marker(self):
        with self.assertRaises(ValueError):
            dynamic_runner.run_queue(
                self.report(), str(self.binary), cmd="id",
                check="/tmp/m123", check_search=True, log=lambda *_: None)

    def test_retry_on_error_sends_page_field_request(self):
        effect = self.folder / "pwned"
        plan = {"uri": "/goform/Set", "fields": {"a": "1", "payload": "x"},
                "payload_key": "payload"}
        with patch.object(dynamic_runner, "find_runtime", return_value=self.runtime()), \
                patch.object(dynamic_runner, "ServiceSession", FakeSession), \
                patch("mango.dynamic.dynamic_retry.plan_retry", return_value=plan) as planner:
            FakeSession.start_ok, FakeSession.control, FakeSession.effect = True, "no-crash", None
            result = dynamic_runner.run_queue(
                self.report(chain_value=chain(sink="system", category="ci")),
                str(self.binary), rootfs=str(self.folder), cmd="id",
                check=str(effect), log=lambda *_: None)
        rows = result["results"][0]["rows"]
        self.assertEqual(planner.call_count, 1)
        self.assertTrue(rows[-1].get("retry"))
        self.assertEqual(rows[-1]["req"]["method"], "POST")
        self.assertIn("a=1", rows[-1]["req"]["body"])
        self.assertIn("payload=x", rows[-1]["req"]["body"])

    def test_binary_hash_mismatch_refuses_to_run(self):
        with self.assertRaises(ValueError):
            dynamic_runner.run_queue(self.report(sha="0" * 64), str(self.binary),
                                     dry_run=True, log=lambda *_: None)

    def test_run_for_folder_writes_and_attaches(self):
        (self.folder / "report.json").write_text(
            json.dumps(self.report(), ensure_ascii=False), encoding="utf-8")
        with patch.object(dynamic_runner, "find_runtime", return_value=None):
            result = dynamic_runner.run_for_folder(self.folder, {})
        self.assertTrue((self.folder / "dynamic.json").is_file())
        self.assertTrue((self.folder / "dynamic.md").is_file())
        report = json.loads((self.folder / "report.json").read_text(encoding="utf-8"))
        self.assertIn("dynamic", report)
        self.assertEqual(report["reviews"][0]["review"]["dynamic_verdict"],
                         "dynamic_unverified")
        self.assertIsNone(result["measurements"]["runtime"])

    def test_attach_updates_report_markdown_and_triage(self):
        (self.folder / "report.json").write_text(
            json.dumps(self.report(), ensure_ascii=False), encoding="utf-8")
        (self.folder / "report.md").write_text(
            "# 静态报告\n\n- 未执行动态验证。\n", encoding="utf-8")
        result = {
            "schema": "mango-dynamic/1",
            "binary": str(self.binary), "binary_sha256": self.digest,
            "measurements": {
                "runtime": "fake", "dry_run": False, "max_payloads": 3,
                "timeout": 4.0, "one_shot": True, "retry_on_error": True,
                "port": 80,
            },
            "results": [{
                "chain_index": 0, "function": "formX", "address": "0x1000",
                "endpoint": "/goform/SetPPTPServer", "source": "websGetVar",
                "source_param": "x", "sink": "system", "sink_category": "ci",
                "via": "x", "verdict": "dynamic_crash", "rows": [],
            }],
            "counts": {"chains": 1},
            "verdicts": {"dynamic_confirmed": 0, "dynamic_crash": 1,
                         "dynamic_unverified": 0, "dynamic_no_crash": 0},
            "positive": 1, "control": {"status": "no-crash"}, "env_broken": False,
        }
        dynamic_runner.attach_to_report(
            self.folder, result, self.folder / "dynamic.json",
            self.folder / "dynamic.md")
        report = json.loads((self.folder / "report.json").read_text(encoding="utf-8"))
        self.assertEqual(report["dynamic_validation"], "performed")
        self.assertEqual(report["reviews"][0]["review"]["dynamic_verdict"],
                         "dynamic_crash")
        triage = json.loads((self.folder / "triage.json").read_text(encoding="utf-8"))
        self.assertEqual(triage["sites_view"][0]["dynamic_verdicts"],
                         ["dynamic_crash"])
        markdown = (self.folder / "report.md").read_text(encoding="utf-8")
        self.assertIn("动态验证", markdown)
        self.assertNotIn("未执行动态验证", markdown)
        header = (self.folder / "triage.csv").read_text(
            encoding="utf-8-sig").splitlines()[0]
        self.assertIn("dynamic_verdicts", header)

    def test_guess_arch_reads_endianness(self):
        self.assertEqual(dynamic_runner.guess_arch(str(self.binary)), "mipsel")
        other = self.folder / "other"
        other.write_bytes(elf_bytes(machine=8, little=False))
        self.assertEqual(dynamic_runner.guess_arch(str(other)), "mips")

    def test_busybox_symlink_gets_explicit_applet(self):
        root = self.folder / "rootfs"
        (root / "bin").mkdir(parents=True)
        (root / "bin" / "busybox").write_bytes(elf_bytes(machine=8, little=False))
        (root / "usr" / "sbin").mkdir(parents=True)
        link = root / "usr" / "sbin" / "httpd"
        try:
            os.symlink("../../bin/busybox", link)
        except OSError as exc:
            self.skipTest(f"无法创建符号链接：{exc}")
        self.assertEqual(
            dynamic_runner._busybox_applet(str(root), str(link)), "httpd")
        self.assertIsNone(dynamic_runner._busybox_applet(
            str(root), str(root / "bin" / "busybox")))
        args = dynamic_runner._popen_kwargs(
            {"prefix": [], "exe": str(link), "env": {}, "cwd": ".",
             "applet": "httpd", "args": ["-f", "-p", "{port}"]}, 80)["args"]
        self.assertEqual(args, ["httpd", "-f", "-p", "80"])

    @unittest.skipUnless(os.name == "nt", "只在 Windows 上验证不会 native 执行 ELF")
    def test_windows_does_not_use_native_for_elf(self):
        with patch.object(dynamic_runner.platform, "machine", return_value="AMD64"), \
                patch.object(dynamic_runner.shutil, "which", return_value=None):
            self.assertIsNone(dynamic_runner.find_runtime(
                "x86_64", None, str(self.binary)))

    def test_rejects_bad_budget(self):
        with self.assertRaises(ValueError):
            dynamic_runner.run_queue(self.report(), str(self.binary),
                                     max_payloads=0, dry_run=True, log=lambda *_: None)

    def test_config_source_is_skipped(self):
        config_chain = chain()
        config_chain["source"]["kind"] = "configuration_unverified"
        with self.assertRaises(ValueError) as raised:
            dynamic_runner.run_queue(self.report(chain_value=config_chain),
                                     str(self.binary), dry_run=True, log=lambda *_: None)
        self.assertIn("配置源", str(raised.exception))


SERVER = r'''
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(sys.argv[1])
MODE = sys.argv[2] if len(sys.argv) > 2 else ""


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.answer()

    def do_POST(self):
        self.answer()

    def answer(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        if MODE == "control-crash" or self.path != "/":
            sys.stderr.write("Segmentation fault\n")
            sys.stderr.flush()
            os._exit(1)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"OK")

    def log_message(self, *args):
        pass


ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
'''


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class TestRealHttpSession(unittest.TestCase):
    """用 Python 假服务真跑一遍：起服务、打对照组、发请求、判崩溃。"""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.folder = Path(self.tmp.name)
        self.binary = self.folder / "httpd"
        self.binary.write_bytes(elf_bytes())
        self.server = self.folder / "server.py"
        self.server.write_text(SERVER, encoding="utf-8")
        self.port = free_port()

    def tearDown(self):
        self.tmp.cleanup()

    def runtime(self, mode=""):
        return {"label": "python-fake", "prefix": [sys.executable],
                "exe": str(self.server), "env": {}, "cwd": str(self.folder),
                "args": ["{port}", mode]}

    def report(self):
        return {
            "binary": str(self.binary),
            "binary_sha256": hashlib.sha256(self.binary.read_bytes()).hexdigest(),
            "function": "formX", "address": "0x1000",
            "flow": {"chains": [chain()]},
            "endpoints": [{"endpoint": "/crash", "handler": "formX",
                           "handler_address": "0x1000", "mapping_status": "found",
                           "method": "registration", "evidence": {}}],
            "dynamic_queue": [{"function": "formX", "address": "0x1000",
                               "chain_index": 0}],
            "reviews": [{"chain_index": 0, "review": {}}],
        }

    def test_control_ok_then_real_crash(self):
        with patch.object(dynamic_runner, "find_runtime",
                          return_value=self.runtime("")):
            result = dynamic_runner.run_queue(
                self.report(), str(self.binary), port=self.port,
                max_payloads=1, timeout=3, log=lambda *_: None)
        self.assertEqual(result["control"]["status"], "no-crash")
        item = result["results"][0]
        self.assertEqual(item["verdict"], "dynamic_crash")
        self.assertEqual(item["rows"][0]["result"]["status"], "crash")
        self.assertEqual(item["rows"][0]["result"]["signal"], "SIGSEGV")

    def test_control_crash_marks_env_broken(self):
        with patch.object(dynamic_runner, "find_runtime",
                          return_value=self.runtime("control-crash")):
            result = dynamic_runner.run_queue(
                self.report(), str(self.binary), port=self.port,
                max_payloads=1, timeout=3, log=lambda *_: None)
        self.assertTrue(result["env_broken"])
        self.assertTrue(all(row["result"]["status"] == "env-broken"
                            for row in result["results"][0]["rows"]))

    def test_service_identity_gate_blocks_before_request(self):
        calls = []

        def verify():
            calls.append(True)
            return {"verified": False,
                    "expected_binaries": ["/httpd"]}

        with patch.object(dynamic_runner, "find_runtime",
                          return_value=self.runtime("")):
            result = dynamic_runner.run_queue(
                self.report(), str(self.binary), port=self.port,
                max_payloads=1, timeout=3, log=lambda *_: None,
                service_identity_gate=True,
                service_identity_verifier=verify)
        self.assertEqual(result["control"]["status"],
                         "service-identity-failed")
        row = result["results"][0]["rows"][0]
        self.assertEqual(row["result"]["status"], "service-identity-failed")
        self.assertEqual(result["results"][0]["verdict"],
                         "dynamic_unverified")
        self.assertGreaterEqual(len(calls), 2)
        self.assertEqual(len(result["service_identity_checks"]), len(calls))
        self.assertTrue(result["measurements"]["service_identity_gate"])

    def test_service_identity_receipt_is_attached_to_requests(self):
        def verify():
            return {"verified": True,
                    "expected_binaries": ["/httpd"],
                    "matched": [{"port": self.port, "owners": [
                        {"pid": 1, "target_binary": "/httpd"}]}]}

        with patch.object(dynamic_runner, "find_runtime",
                          return_value=self.runtime("")):
            result = dynamic_runner.run_queue(
                self.report(), str(self.binary), port=self.port,
                max_payloads=1, timeout=3, log=lambda *_: None,
                service_identity_gate=True,
                service_identity_verifier=verify)
        self.assertEqual(result["control"]["status"], "no-crash")
        self.assertTrue(result["control"]["service_identity"]["verified"])
        row = result["results"][0]["rows"][0]
        self.assertTrue(row["result"]["service_identity"]["verified"])
        self.assertEqual(row["result"]["service_identity"]["expected_binaries"],
                         ["/httpd"])

    def test_service_identity_record_mode_does_not_block(self):
        def verify():
            return {"verified": False,
                    "expected_binaries": ["/httpd"]}

        with patch.object(dynamic_runner, "find_runtime",
                          return_value=self.runtime("")):
            result = dynamic_runner.run_queue(
                self.report(), str(self.binary), port=self.port,
                max_payloads=1, timeout=3, log=lambda *_: None,
                service_identity_record=True,
                service_identity_verifier=verify)
        self.assertEqual(result["control"]["status"], "no-crash")
        self.assertFalse(
            result["control"]["service_identity"]["verified"])
        row = result["results"][0]["rows"][0]
        self.assertNotEqual(row["result"]["status"],
                            "service-identity-failed")
        self.assertFalse(row["result"]["service_identity"]["verified"])

    def test_service_identity_gate_rejects_one_shot(self):
        with self.assertRaises(ValueError):
            dynamic_runner.run_queue(
                self.report(), str(self.binary), dry_run=True,
                one_shot=True, service_identity_gate=True,
                service_identity_verifier=lambda: {"verified": True},
                log=lambda *_: None)


class TestBatchHook(unittest.TestCase):
    def test_disabled_by_default(self):
        batch = {"binary": "httpd"}
        self.assertIsNone(batch_analysis._run_dynamic(
            batch, {"id": "C1"}, {}, Path(".")))
        self.assertNotIn("dynamic_results", batch)

    def test_enabled_records_summary(self):
        fake = {"verdicts": {name: 0 for name in dynamic_rules.CHAIN_VERDICTS},
                "counts": {}, "positive": 1, "env_broken": False}
        fake["verdicts"]["dynamic_crash"] = 1
        with patch("mango.dynamic.dynamic_runner.run_for_folder", return_value=fake) as runner:
            batch = {"binary": "httpd", "dynamic": {"enabled": True, "port": 80}}
            summary = batch_analysis._run_dynamic(
                batch, {"id": "C1"}, {}, Path("."))
        runner.assert_called_once()
        self.assertEqual(summary["verdicts"]["dynamic_crash"], 1)
        self.assertEqual(batch["dynamic_results"]["C1"]["positive"], 1)

    def test_failure_is_recorded_not_raised(self):
        with patch("mango.dynamic.dynamic_runner.run_for_folder", side_effect=ValueError("no keep")):
            batch = {"binary": "httpd", "dynamic": {"enabled": True}}
            summary = batch_analysis._run_dynamic(batch, {"id": "C2"}, {}, Path("."))
        self.assertIn("no keep", summary["error"])
        self.assertIn("C2", batch["dynamic_results"])


class _ResponseSocket:
    def sendall(self, data):
        return None

    def settimeout(self, timeout):
        return None

    def recv(self, size):
        return b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\n{}"

    def close(self):
        return None


class _ChunkedResponseSocket:
    def __init__(self, parts):
        self.parts = list(parts)

    def sendall(self, data):
        return None

    def settimeout(self, timeout):
        return None

    def recv(self, size):
        return self.parts.pop(0) if self.parts else b""

    def close(self):
        return None


class TestServiceResponseRead(unittest.TestCase):
    def test_response_body_split_across_packets_is_fully_read(self):
        header = b"HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\n\r\n"
        body = b"<wps><pin>00000000</pin></wps>"
        fake = _ChunkedResponseSocket([header, body])
        session = dynamic_runner.ServiceSession.__new__(dynamic_runner.ServiceSession)
        session.ok = True
        session.cookie = ""
        session.host = "127.0.0.1"
        session.port = 80
        session.proc = None
        session.label = "fake"
        with patch.object(dynamic_runner.socket, "create_connection",
                          return_value=fake), \
                patch.object(poc_build, "render_http", return_value=b"request"):
            result = session.request(
                {"method": "GET", "path": "/", "port": 80}, timeout=1.0)
        self.assertEqual(result["resp_len"], len(header) + len(body))
        self.assertIn("<pin>00000000</pin>", result["resp_full"])
        self.assertEqual(result["http_status"], 200)
        self.assertTrue(result["transport"]["connected"])
        self.assertTrue(result["transport"]["sent"])
        self.assertFalse(result["transport"]["truncated"])

    def test_connect_failure_is_not_marked_sent(self):
        session = dynamic_runner.ServiceSession.__new__(dynamic_runner.ServiceSession)
        session.ok = True
        session.cookie = ""
        session.host = "127.0.0.1"
        session.port = 80
        session.proc = None
        session.label = "fake"
        with patch.object(dynamic_runner.socket, "create_connection",
                          side_effect=OSError("connection refused")):
            result = session.request(
                {"method": "GET", "path": "/", "port": 80}, timeout=1.0)
        self.assertEqual(result["status"], "no-listener")
        self.assertFalse(result["connected"])
        self.assertFalse(result["sent"])
        self.assertEqual(result["transport"]["stage"], "connect")

    def test_incomplete_body_is_recorded_as_truncated(self):
        fake = _ChunkedResponseSocket([
            b"HTTP/1.0 200 OK\r\nContent-Length: 10\r\n\r\n{}"])
        session = dynamic_runner.ServiceSession.__new__(dynamic_runner.ServiceSession)
        session.ok = True
        session.cookie = ""
        session.host = "127.0.0.1"
        session.port = 80
        session.proc = None
        session.label = "fake"
        with patch.object(dynamic_runner.socket, "create_connection",
                          return_value=fake), \
                patch.object(poc_build, "render_http", return_value=b"request"):
            result = session.request(
                {"method": "GET", "path": "/", "port": 80}, timeout=1.0)
        self.assertEqual(result["http_status"], 200)
        self.assertEqual(result["transport"]["content_length"], 10)
        self.assertTrue(result["transport"]["truncated"])
        self.assertTrue(result["transport"]["sent"])

    def test_login_redirect_is_recorded_as_auth_required(self):
        response = (b"HTTP/1.0 302 Redirect\r\n"
                    b"Location: http://192.168.0.1/login.html\r\n"
                    b"Content-Length: 0\r\n\r\n")
        fake = _ChunkedResponseSocket([response])
        session = dynamic_runner.ServiceSession.__new__(dynamic_runner.ServiceSession)
        session.ok = True
        session.cookie = ""
        session.host = "192.168.0.1"
        session.port = 80
        session.proc = None
        session.label = "fake"
        with patch.object(dynamic_runner.socket, "create_connection",
                          return_value=fake), \
                patch.object(poc_build, "render_http", return_value=b"request"):
            result = session.request(
                {"method": "POST", "path": "/goform/protected", "port": 80},
                timeout=1.0)
        self.assertEqual(result["status"], "auth-required")
        self.assertEqual(result["auth_challenge"]["http_status"], 302)
        self.assertEqual(result["auth_challenge"]["location"],
                         "http://192.168.0.1/login.html")
        self.assertIn("不能算未崩溃", result["note"])

    def test_portal_session_cookie_placeholder_is_replaced(self):
        session = dynamic_runner.ServiceSession.__new__(
            dynamic_runner.ServiceSession)
        session.ok = True
        session.cookie = "uid=REAL_UID"
        session.host = "127.0.0.1"
        session.port = 80
        session.proc = None
        session.label = "fake"
        seen = []

        def render(req):
            seen.append(req)
            return b"request"

        with patch.object(dynamic_runner.socket, "create_connection",
                          return_value=_ResponseSocket()), \
                patch.object(poc_build, "render_http", side_effect=render):
            session.request(
                {"method": "GET", "path": "/", "port": 80,
                 "headers": {"Cookie": "uid=<portal_session_uid>"}},
                timeout=1.0)
        self.assertEqual(seen[0]["headers"]["Cookie"], "uid=REAL_UID")

    def test_set_cookie_is_stored_and_sent_on_next_request(self):
        class CookieSocket:
            def sendall(self, data):
                return None

            def settimeout(self, timeout):
                return None

            def recv(self, size):
                return (b"HTTP/1.1 200 OK\r\n"
                        b"Set-Cookie: sessionid=abc; Path=/\r\n"
                        b"Content-Length: 2\r\n\r\nOK")

            def close(self):
                return None

        session = dynamic_runner.ServiceSession.__new__(
            dynamic_runner.ServiceSession)
        session.ok = True
        session.cookie = ""
        session.host = "127.0.0.1"
        session.port = 80
        session.proc = None
        session.label = "fake"
        seen = []

        def render(req):
            seen.append(req)
            return b"request"

        with patch.object(dynamic_runner.socket, "create_connection",
                          return_value=CookieSocket()), \
                patch.object(poc_build, "render_http", side_effect=render):
            session.request({"method": "GET", "path": "/", "port": 80},
                            timeout=1.0)
            session.request({"method": "GET", "path": "/next", "port": 80},
                            timeout=1.0)
        self.assertEqual(seen[1]["headers"].get("Cookie"),
                         "sessionid=abc")


class _DelayedCrashProc:
    def __init__(self):
        self.calls = 0
        self.returncode = -11

    def poll(self):
        self.calls += 1
        return None if self.calls == 1 else -11

    def communicate(self, timeout=None):
        return b"", b""


class TestPostResponseCrashWindow(unittest.TestCase):
    def test_response_then_delayed_sigsegv_is_crash(self):
        session = dynamic_runner.ServiceSession.__new__(dynamic_runner.ServiceSession)
        session.ok = True
        session.cookie = ""
        session.host = "127.0.0.1"
        session.port = 80
        session.proc = _DelayedCrashProc()
        session.label = "fake"
        with patch.object(dynamic_runner.socket, "create_connection",
                          return_value=_ResponseSocket()), \
                patch.object(poc_build, "render_http", return_value=b"request"):
            result = session.request(
                {"method": "GET", "path": "/", "port": 80}, timeout=1.0)
        self.assertEqual(result["status"], "crash")
        self.assertEqual(result["exit"], -11)
        self.assertEqual(result["signal"], "SIGSEGV")


class TestExternalService(unittest.TestCase):
    def test_external_session_does_not_spawn_or_stop_process(self):
        runtime = {"label": "fake", "prefix": [], "exe": "/bin/false",
                   "args": [], "cwd": "."}
        session = dynamic_runner.ServiceSession(
            runtime, port=80, host="127.0.0.1", external_service=True)
        with patch.object(dynamic_runner, "_port_open", return_value=True), \
                patch.object(dynamic_runner.subprocess, "Popen") as popen:
            self.assertTrue(session.start())
            popen.assert_not_called()
            session.stop()
        self.assertIsNone(session.proc)

    def test_udp_multicast_ensures_route_before_send(self):
        fake_sock = Mock()
        with patch.object(dynamic_runner.socket, "socket", return_value=fake_sock), \
                patch("mango.dynamic.runtime_env.ensure_multicast_route") as route:
            out = dynamic_runner.run_udp_request(
                {"host": "239.255.255.250", "port": 1900,
                 "udp_payload": "M-SEARCH"}, timeout=0.1,
                multicast_interface="br0")
        route.assert_called_once()
        self.assertEqual(route.call_args.args[0], "br0")
        self.assertTrue(fake_sock.sendto.called)
        self.assertEqual(out["status"], "no-crash")

    def test_child_signal_from_trace_detects_segv(self):
        text = ("11272 --- SIGCHLD {si_signo=SIGCHLD, si_code=CLD_DUMPED, "
                "si_pid=47049, si_status=SIGSEGV} ---\n"
                "47049 +++ killed by SIGSEGV (core dumped) +++\n")
        self.assertEqual(dynamic_runner.child_signal_from_trace(text), "SIGSEGV")
        self.assertEqual(dynamic_runner.child_signal_from_trace("normal exit"), "")

    def test_child_trace_window_reads_appended_signal(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "trace.log"
            path.write_text("")
            session = dynamic_runner.ServiceSession(
                {"label": "fake", "prefix": [], "exe": "/bin/false",
                 "args": [], "cwd": "."},
                port=80, external_service=True, child_signal_monitor=True)
            session._child_trace_path = path
            session._child_trace_offset = 0
            with path.open("a", encoding="utf-8") as handle:
                handle.write("47049 +++ killed by SIGSEGV (core dumped) +++\n")
            self.assertEqual(session._wait_child_signal(0.1), "SIGSEGV")


class TestQueueRefresh(unittest.TestCase):
    def test_old_queue_with_hidden_bounded_chain_is_refreshed(self):
        source = {"api": "get_cgi", "kind": "external_input_candidate",
                  "source_param": None}
        helper = {
            "source": source,
            "sink": {"api": "strcpy", "arguments": ["global", "v"],
                     "via": "v", "argument_index": 1, "sink_category": "bof"},
            "guard": "if (strstr(key, \"wep\"))",
            "memory_write": {"destination": {"name": "global"}},
        }
        stack = {
            "source": source,
            "sink": {"api": "strcpy", "arguments": ["v19", "v16"],
                     "via": "v16", "argument_index": 0, "sink_category": "bof"},
            "guard": "if (strcmp(key, \"dmz_ipaddr\") && strcmp(key, \"hostname\"))",
            "memory_write": {"destination": {
                "name": "v19", "capacity_bytes": 1024}},
        }
        fmt = {
            "source": source,
            "sink": {"api": "sprintf", "arguments": ["g", "\"%s\""],
                     "via": "g", "argument_index": 0, "sink_category": "bof"},
            "guard": "if (x)", "memory_write": {"destination": {"name": "g"}},
        }
        report = {
            "function": "set_basic_api", "address": "0x41b6b0",
            "flow": {"chains": [helper, stack, fmt]},
            "dynamic_queue": [
                {"chain_index": 0, "function": "set_basic_api"},
                {"chain_index": 2, "function": "set_basic_api"},
            ],
            "keep": {"function": "set_basic_api", "address": "0x41b6b0",
                     "decision": "keep", "chains": [
                {"chain_index": 0, "decision": "keep"},
                {"chain_index": 1, "decision": "keep"},
                {"chain_index": 2, "decision": "keep"},
            ]},
        }
        selected, skipped = dynamic_runner._queue_chains(report, None)
        self.assertEqual([item["queue"]["chain_index"] for item in selected], [1, 0])
        self.assertEqual(skipped, [])

    def test_review_candidate_with_found_endpoint_selects_ranked_chains(self):
        source = {"api": "websGetVar", "kind": "external_direct",
                  "source_param": "wifi_chkHz"}
        fmt = {
            "source": source,
            "sink": {"api": "sprintf", "arguments": ["v7", "Var"],
                     "via": "Var", "argument_index": 1,
                     "sink_category": "bof"},
            "guard": "", "memory_write": {"destination": {"name": "v7"}},
        }
        copy_chain = {
            "source": source,
            "sink": {"api": "strcpy", "arguments": ["g", "v"],
                     "via": "v", "argument_index": 1,
                     "sink_category": "bof"},
            "guard": "", "memory_write": {"destination": {"name": "g"}},
        }
        report = {
            "function": "fromSetWirelessRepeat", "address": "0x45d628",
            "flow": {"chains": [fmt, copy_chain]},
            "dynamic_queue": [],
            "keep": {"function": "fromSetWirelessRepeat",
                     "address": "0x45d628", "decision": "review",
                     "keep_count": 2, "chains": [
                         {"chain_index": 0, "decision": "keep"},
                         {"chain_index": 1, "decision": "keep"}]},
            "endpoints": [{
                "endpoint": "WifiExtraSet",
                "handler": "fromSetWirelessRepeat",
                "handler_address": "0x45d628",
                "method": "registration",
                "mapping_status": "found"}],
        }
        selected, skipped = dynamic_runner._queue_chains(
            report, None, allow_review=True)
        self.assertEqual([item["queue"]["chain_index"] for item in selected],
                         [1, 0])
        self.assertEqual(skipped, [])
        report["endpoints"][0]["mapping_status"] = "candidate"
        self.assertFalse(dynamic_runner._review_endpoint(report))

    def test_review_only_representative_chain_selects_queue(self):
        source = {"api": "sub_8B1E4", "kind": "controllability_unverified",
                  "source_param": None}
        chain = {
            "source": source,
            "sink": {"api": "fprintf", "arguments": ["a2", "\"%s\""],
                     "via": "v6", "argument_index": 1,
                     "sink_category": "bof"},
            "guard": "", "memory_write": {},
        }
        report = {
            "function": "sub_8BCC0", "address": "0x8bcc0",
            "flow": {"chains": [chain]}, "dynamic_queue": [],
            "keep": {
                "function": "sub_8BCC0", "address": "0x8bcc0",
                "decision": "review", "keep_count": 0,
                "review_count": 1, "representative_chain": 0,
                "representative": {
                    "source_api": "sub_8B1E4", "sink": "fprintf",
                    "sink_args": ["a2", "\"%s\""], "via": "v6"},
                "chains": [{"chain_index": 0, "decision": "review"}],
            },
            "endpoints": [{
                "endpoint": "/create_sdn_profile.cgi",
                "handler": "sub_8BCC0",
                "handler_address": "0x8bcc0",
                "mapping_status": "found"}],
        }
        selected, skipped = dynamic_runner._queue_chains(
            report, None, allow_review=True)
        self.assertEqual(len(selected), 1)
        self.assertEqual(selected[0]["queue"]["function"], "sub_8BCC0")
        self.assertEqual(selected[0]["queue"]["chain_index"], 0)
        self.assertEqual(skipped, [])

    def test_filtered_helper_with_caller_endpoint_selects_ranked_chains(self):
        source = {
            "api": "websGetVar", "kind": "external_input_candidate",
            "source_param": None,
            "arguments": ["(int)a1", '"list"', "(int)&unk_4DC3AC"],
            "location": {"function": "fromSetIpMacBind",
                         "function_address": "0x48ea68"},
        }
        fmt = {
            "source": source,
            "sink": {"api": "sprintf",
                     "arguments": ["v6", '"%s;%s;0"', "v8", "v7"],
                     "via": "v8", "argument_index": 2,
                     "sink_category": "bof"},
            "guard": "", "memory_write": {"destination": {
                "name": "v6", "capacity_bytes": 128}},
        }
        copy_chain = {
            "source": source,
            "sink": {"api": "strcpy", "arguments": ["v4", "*a2"],
                     "via": "a2", "argument_index": 1,
                     "sink_category": "bof"},
            "guard": "", "memory_write": {"destination": {
                "name": "v4", "capacity_bytes": 128}},
        }
        report = {
            "function": "sub_48E628", "address": "0x48e628",
            "flow": {"chains": [fmt, copy_chain]},
            "dynamic_queue": [], "endpoints": [],
            "keep": {"function": "sub_48E628", "address": "0x48e628",
                     "decision": "filtered",
                     "filter_reason": "not-form/from-handler-and-no-endpoint",
                     "keep_count": 2, "chains": [
                         {"chain_index": 0, "decision": "keep"},
                         {"chain_index": 1, "decision": "keep"}]},
        }
        endpoints = [{
            "endpoint": "SetIpMacBind", "handler": "fromSetIpMacBind",
            "handler_address": None, "method": "registration",
            "mapping_status": "candidate"}]
        selected, skipped = dynamic_runner._queue_chains(
            report, None, allow_caller=True, firmware_endpoints=endpoints)
        self.assertEqual([item["queue"]["chain_index"] for item in selected],
                         [1, 0])
        self.assertEqual(skipped, [])


if __name__ == "__main__":
    unittest.main()
