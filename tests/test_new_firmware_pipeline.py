import base64
import json
import shlex
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from mango.dynamic import run_conditions
from mango.dynamic import new_firmware_pipeline as pipeline


def write_assist_folder(parent, name="sub_1"):
    folder = Path(parent) / name
    folder.mkdir(parents=True, exist_ok=True)
    report = {
        "schema": "firmware-study/1", "function": "form_test",
        "binary": "/tmp/httpd",
        "flow": {"chains": [{
            "source": {"api": "sub_100", "source_param": "ssid"},
            "sink": {"api": "strcpy", "sink_category": "bof",
                     "arguments": ["%s", "v1"],
                     "guard": "if (check(a1)) strcpy(v1, a1);"},
            "guard": "if (check(a1)) strcpy(v1, a1);",
        }]},
    }
    dynamic = {
        "schema": "mango-dynamic-validation/1",
        "measurements": {
            "binary": "/tmp/httpd", "rootfs": "/tmp/rootfs", "arch": "mipsel",
            "host": "127.0.0.1", "port": 80, "timeout": 3.0,
            "bootstrap_path": "/main.html", "cmd": "touch /tmp/effect",
            "check": "/tmp/effect", "max_payloads": 3,
        },
        "results": [{
            "chain_index": 0, "function": "form_test",
            "verdict": "dynamic_no_crash", "endpoint": "/goform/test",
            "source_param": "ssid", "sink": "strcpy",
            "sink_category": "bof",
            "rows": [{
                "req": {"channel": "form", "param": "ssid", "value": "A" * 8,
                        "method": "POST", "path": "/goform/test",
                        "host": "127.0.0.1", "port": 80,
                        "headers": {"Content-Type":
                                    "application/x-www-form-urlencoded"},
                        "body": "ssid=AAAAAAAA"},
                "result": {"status": "no-crash",
                           "resp": "HTTP/1.1 200 OK\n\nok", "resp_len": 22},
            }],
        }],
    }
    coverage = {
        "schema": "mango-coverage-feedback/1",
        "chains": [{
            "chain_index": 0, "function": "form_test", "positive": False,
            "input_dependency": {"input_dependent": True, "new_pcs": 4},
            "firmagent": {
                "positive": False, "new_coverage": 4, "coverage_total": 9,
                "max_generations": 2, "max_corpus": 3,
                "corpus": [{}, {}],
                "attempts": [
                    {"generation": 1, "operator": "type:integer",
                     "new_pcs": 2, "pcs": 5, "status": "no-crash"},
                    {"generation": 2, "operator": "length:A",
                     "new_pcs": 2, "pcs": 7, "status": "no-crash"},
                ],
            },
        }],
    }
    (folder / "report.json").write_text(
        json.dumps(report, ensure_ascii=False), encoding="utf-8")
    (folder / "dynamic.json").write_text(
        json.dumps(dynamic, ensure_ascii=False), encoding="utf-8")
    (folder / "coverage-feedback.json").write_text(
        json.dumps(coverage, ensure_ascii=False), encoding="utf-8")
    return folder


def assist_chat():
    replies = [
        json.dumps({"candidates": [{
            "param": "ssid", "value": "B" * 32, "reason": "coverage-guided seed"}]}),
        json.dumps({"taint": "tainted", "confidence": 0.7,
                    "reason": "propagation reaches strcpy", "candidates": []}),
    ]
    calls = []

    def chat(messages, **options):
        calls.append((messages, options))
        return replies.pop(0)

    return chat, calls


class TestRuntimeAssistanceAudit(unittest.TestCase):
    def test_qemu_copy_and_loader_path_are_not_runtime_assistance(self):
        adapter = {"actions": [{"name": "start", "steps": [
            {"kind": "copy_host_file",
             "args": {"src": "/usr/bin/qemu-mips-static",
                      "dst": "/qemu-mips-static"}},
            {"kind": "start_process", "args": {
                "argv": ["/bin/httpd"],
                "env": {"PATH": "/bin", "LD_LIBRARY_PATH": "/lib"}}},
        ]}]}
        assistance = pipeline.runtime_assistance(adapter)
        self.assertFalse(assistance["runtime_assisted"])
        self.assertEqual(assistance["assets"], [])
        self.assertEqual(assistance["env_overrides"], [])


class TestChatAdapter(unittest.TestCase):
    def test_make_chat_accepts_messages_only_and_config_signatures(self):
        class FakeClient:
            def __init__(self, config, **kwargs):
                self.config = config
                self.options = kwargs
                self.calls = []

            def __call__(self, config, messages, **kwargs):
                self.calls.append((config, messages, kwargs))
                return "ok"

            def usage_summary(self):
                return {"calls": len(self.calls)}

        with patch("mango.dynamic.online_client.OnlineChatClient", FakeClient):
            chat = pipeline._make_chat({"llm_model": "test"}, "/tmp/ledger", 2, 1000)
        messages = [{"role": "user", "content": "hi"}]
        self.assertEqual(chat(messages), "ok")
        self.assertEqual(chat({"llm_model": "test"}, messages, max_tokens=5), "ok")
        self.assertEqual(chat.usage_summary(), {"calls": 2})

    def test_host_assets_and_ld_preload_mark_runtime_assisted(self):
        adapter = {"actions": [{"name": "runtime_probe_assets", "steps": [
            {"kind": "copy_host_file",
             "args": {"src": "/usr/bin/qemu-arm-static",
                      "dst": "/qemu-arm-static"}},
            {"kind": "copy_host_file",
             "args": {"src": "/assets/libnvram_shim.so",
                      "dst": "/lib/libnvram_shim.so"}},
            {"kind": "copy_host_file",
             "args": {"src": "/assets/nvram", "dst": "/dev/nvram"}},
            {"kind": "start_process", "args": {
                "argv": ["/bin/httpd"],
                "env": {"QEMU_SET_ENV": "LD_PRELOAD=/lib/libnvram_shim.so"}}},
        ]}]}
        assistance = pipeline.runtime_assistance(adapter)
        self.assertTrue(assistance["runtime_assisted"])
        self.assertEqual(
            [item["dst"] for item in assistance["assets"]],
            ["/lib/libnvram_shim.so", "/dev/nvram"])
        self.assertEqual(
            assistance["env_overrides"][0]["key"], "QEMU_SET_ENV")
        meta = pipeline._with_dynamic_audit(
            {"profile_assisted": False}, {"accepted_adapter": adapter}, False)
        self.assertTrue(meta["runtime_assisted"])
        self.assertEqual(len(meta["runtime_assistance"]["assets"]), 2)


class TestLocalPipeline(unittest.TestCase):
    def test_wires_discovery_hints_acceptance_and_outputs(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg = tmp / "config.json"
            cfg.write_text("{}", encoding="utf-8")
            captured = {}

            def fake_disc(rootfs, config_path, log=print, **kw):
                captured["discover"] = (rootfs, config_path)
                return {"status": "adapter_proposed",
                        "staged": {"facts": {"notes": []}},
                        "adapter": {"actions": [{"name": "a", "steps": []}]}}

            def fake_repair(rootfs, reports, binary, staged_path, adapter_path,
                            **kw):
                captured["repair"] = kw
                captured["staged"] = json.loads(
                    Path(staged_path).read_text(encoding="utf-8"))
                return {"stage": "dynamic_done",
                        "accepted_adapter": {"actions": []},
                        "record_count": 1, "positive_count": 0}

            acceptance = [{"kind": "http_status", "status": 200}]
            with patch.object(pipeline.runner, "discover_runtime_adapter",
                              fake_disc), \
                    patch.object(pipeline.runner,
                                 "run_new_firmware_with_repair", fake_repair):
                result = pipeline.run_local_pipeline(
                    str(tmp / "rootfs"), str(tmp / "reports"),
                    str(tmp / "rootfs/httpd"), str(cfg),
                    outdir=str(tmp / "out"), acceptance=acceptance,
                    hints=["ensure br0"], max_rounds=3,
                    max_calls=5, max_total_tokens=9000,
                    repair_max_tokens=500, chat=object(),
                    service_identity_gate=True,
                    service_identity_record=True,
                    init_probe_timeout=2.5, init_probe_settle=0.5,
                    init_probe_max_commands=4, init_probe_wait_timeout=9.0)

            self.assertEqual(result["stage"], "dynamic_done")
            self.assertEqual(captured["repair"]["acceptance"], acceptance)
            self.assertEqual(captured["repair"]["max_rounds"], 3)
            self.assertEqual(captured["repair"]["repair_max_tokens"], 500)
            self.assertTrue(captured["repair"]["service_identity_gate"])
            self.assertTrue(captured["repair"]["service_identity_record"])
            self.assertEqual(
                captured["repair"]["init_probe_timeout"], 2.5)
            self.assertEqual(
                captured["repair"]["init_probe_settle"], 0.5)
            self.assertEqual(
                captured["repair"]["init_probe_max_commands"], 4)
            self.assertEqual(
                captured["repair"]["init_probe_wait_timeout"], 9.0)
            self.assertEqual(
                captured["staged"]["facts"]["environment_hints"], ["ensure br0"])
            for name in ("discovery.json", "staged.json",
                         "proposed-adapter.json", "repair.json",
                         "accepted-adapter.json", "result.json",
                         "rootfs-preflight.json"):
                self.assertTrue((tmp / "out" / name).is_file(), name)
            self.assertEqual(result["pipeline"]["mode"], "local")
            self.assertFalse(result["pipeline"]["runtime_assisted"])
            self.assertEqual(
                result["pipeline"]["runtime_assistance"]["assets"], [])
            self.assertEqual(result["rootfs_preflight"]["schema"],
                             "mango-rootfs-preflight/1")

    def test_missing_acceptance_fails_before_repair(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg = tmp / "config.json"
            cfg.write_text("{}", encoding="utf-8")
            with patch.object(
                    pipeline.runner, "discover_runtime_adapter",
                    return_value={"status": "adapter_proposed",
                                  "staged": {"facts": {}},
                                  "adapter": {"actions": []}}), \
                    patch.object(
                        pipeline.runner, "run_new_firmware_with_repair",
                        side_effect=AssertionError("should not repair")):
                result = pipeline.run_local_pipeline(
                    str(tmp / "rootfs"), str(tmp / "reports"),
                    str(tmp / "rootfs/httpd"), str(cfg),
                    outdir=str(tmp / "out"), chat=object())
            self.assertEqual(result["stage"], "acceptance_required")
            self.assertIn("acceptance", result["error"])

    def test_auto_acceptance_is_passed_without_a_file(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg = tmp / "config.json"
            cfg.write_text("{}", encoding="utf-8")
            captured = {}

            def fake_repair(*args, **kw):
                captured.update(kw)
                return {"stage": "dynamic_done", "accepted_adapter": {"actions": []},
                        "record_count": 1, "positive_count": 0}

            proposed = {"actions": [{
                "name": "check", "steps": [
                    {"kind": "http_request", "args": {"method": "GET", "path": "/"}}]}]}
            with patch.object(
                    pipeline.runner, "discover_runtime_adapter",
                    return_value={"status": "adapter_proposed",
                                  "staged": {"facts": {}}, "adapter": proposed}), \
                    patch.object(pipeline.runner,
                                 "run_new_firmware_with_repair", fake_repair):
                result = pipeline.run_local_pipeline(
                    str(tmp / "rootfs"), str(tmp / "reports"),
                    str(tmp / "rootfs/httpd"), str(cfg),
                    outdir=str(tmp / "out"), acceptance=None, hints=[],
                    chat=object(), evidence_dir=str(tmp / "no-evidence"))
            self.assertEqual(result["stage"], "dynamic_done")
            self.assertEqual(captured["acceptance"],
                             [{"kind": "http_last_status", "status": 200}])

    def test_finalizes_runner_conditions_with_pipeline_flags(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg = tmp / "config.json"
            cfg.write_text("{}", encoding="utf-8")
            rootfs = tmp / "rootfs"
            binary = rootfs / "usr/bin/httpd"
            binary.parent.mkdir(parents=True)
            binary.write_bytes(b"ELF-fake")
            adapter = {"actions": [{"name": "start", "steps": []}]}
            log_path = str(tmp / "httpd-service.log")
            conditions = run_conditions.build_conditions(
                rootfs=str(rootfs), binary=str(binary), arch="mips",
                host="127.0.0.1", port=80, adapter=adapter,
                dynamic_support_profile_enabled=False,
                dynamic_profiles_used=[], coverage_feedback=True,
                auto_endpoint=True, auth_pre_requests=[], timeout=4.0,
                max_payloads=6, qemu_versions=["QEMU test"])
            with patch.object(
                    pipeline.runner, "discover_runtime_adapter",
                    return_value={"status": "adapter_proposed",
                                  "staged": {"facts": {}},
                                  "adapter": adapter}), \
                    patch.object(
                        pipeline.runner, "run_new_firmware_with_repair",
                        return_value={
                            "stage": "dynamic_done",
                            "accepted_adapter": adapter,
                            "run_conditions": conditions,
                            "record_count": 0, "positive_count": 0,
                        }) as run_mock:
                result = pipeline.run_local_pipeline(
                    str(rootfs), str(tmp / "reports"), str(binary), str(cfg),
                    outdir=str(tmp / "out"),
                    acceptance=[{"kind": "http_status", "status": 200}],
                    hints=["ensure br0"], chat=object(),
                    evidence_dir=str(tmp / "no-evidence"),
                    capture_log=log_path)
            finalized = result["run_conditions"]
            self.assertEqual(finalized["canonical"]["inputs"]["hints_used"],
                             True)
            self.assertEqual(finalized["canonical"]["inputs"]["hints_source"],
                             None)
            self.assertEqual(finalized["missing"], [])
            self.assertEqual(result["rootfs_preflight"]["status"], "warnings")
            self.assertEqual(
                run_mock.call_args.kwargs.get("capture_log"), log_path)


class TestAutoDerivation(unittest.TestCase):
    def test_acceptance_comes_from_http_request(self):
        adapter = {"actions": [{"steps": [
            {"kind": "wait_port", "args": {}},
            {"kind": "http_request", "args": {"method": "GET"}}]}]}
        self.assertEqual(pipeline.derive_acceptance(adapter),
                         [{"kind": "http_last_status", "status": 200}])
        self.assertIsNone(pipeline.derive_acceptance(
            {"actions": [{"steps": [{"kind": "mkdir", "args": {}}]}]}))

    def test_acceptance_guards_login_redirect_after_auth_flow(self):
        adapter = {"actions": [
            {"name": "request_login_page", "steps": [
                {"kind": "http_request",
                 "args": {"method": "GET", "path": "/login.asp"}}]},
            {"name": "reach_authenticated_request", "steps": [
                {"kind": "http_request",
                 "args": {"method": "POST", "path": "/login.cgi"}}]},
        ]}
        self.assertEqual(pipeline.derive_acceptance(adapter), [
            {"kind": "http_last_status", "status": 200},
            {"kind": "http_last_body_not_contains", "text": "login.asp"},
        ])

    def test_jnap_check_admin_acceptance_requires_json_shape(self):
        adapter = {"actions": [{"steps": [
            {"kind": "http_request", "args": {
                "method": "POST", "path": "/JNAP/",
                "headers": {
                    "X-JNAP-ACTION":
                        "http://linksys.com/jnap/core/CheckAdminPassword3",
                },
            }}]}]}
        self.assertEqual(pipeline.derive_acceptance(adapter), [
            {"kind": "http_last_status", "status": 200},
            {"kind": "http_body_contains", "text": "isPasswordValid"},
        ])

    def test_auto_hints_uses_matching_accepted_evidence(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            root = tmp / "dlink-m32" / "rootfs"
            root.mkdir(parents=True)
            evidence = tmp / "evidence"
            evidence.mkdir()
            adapter = {
                "acceptance": [{"kind": "http_status", "status": 200}],
                "actions": [{"name": "start_httpd", "steps": [
                    {"kind": "start_process",
                     "args": {"argv": ["/usr/bin/httpd"]}}]}],
            }
            (evidence / "m32_solved_adapter.json").write_text(
                json.dumps(adapter), encoding="utf-8")
            hints, source = pipeline.auto_hints(str(root), evidence)
            self.assertTrue(hints)
            self.assertIn("m32_solved_adapter", source)
            self.assertIn("/usr/bin/httpd", "\n".join(hints))
            other = tmp / "dlink-z999" / "rootfs"
            other.mkdir(parents=True)
            self.assertEqual(pipeline.auto_hints(str(other), evidence), ([], None))


class TestFirmagentAssist(unittest.TestCase):
    def test_local_assist_uses_corpus_evidence_and_leaves_dynamic_alone(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            reports = tmp / "reports"
            folder = write_assist_folder(reports)
            original = (folder / "dynamic.json").read_text(encoding="utf-8")
            chat, calls = assist_chat()
            document = pipeline._run_firmagent_assist_local(
                reports, {"records": [{"folder": "sub_1",
                                       "status": "negative"}]},
                chat, tmp / "out", max_folders=1, max_candidates=1,
                include_taint=True, model_name="fake-model",
                log=lambda *args: None)
            self.assertEqual(document["mode"], "local")
            self.assertFalse(document["verified"])
            self.assertEqual(document["counts"]["candidates_valid"], 1)
            entry = document["folders"][0]
            self.assertEqual(entry["status"], "suggested")
            self.assertEqual(entry["chains"][0]["taint"]["taint"], "tainted")
            self.assertEqual(len(calls), 2)
            packet = json.loads(calls[0][0][1]["content"].split("\n", 1)[1])
            self.assertEqual(packet["firmagent"]["attempt_count"], 2)
            self.assertEqual(packet["firmagent"]["corpus_size"], 2)
            self.assertIn("type:integer", packet["firmagent"]["operators"])
            self.assertEqual((folder / "dynamic.json").read_text(
                encoding="utf-8"), original)
            self.assertTrue((folder / "poc-assist.json").is_file())
            self.assertTrue((tmp / "out" / "firmagent-assist.json").is_file())

    def test_remote_assist_copies_evidence_read_only_on_host(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            folder = write_assist_folder(tmp / "source")
            remote_root = "/remote/reports"

            class FileRemote:
                def __init__(self, prefix):
                    self.prefix = prefix
                    self.calls = []

                def run(self, script, timeout=420):
                    self.calls.append(script)
                    for name in ("dynamic.json", "report.json",
                                 "coverage-feedback.json"):
                        path = self.prefix + "/sub_1/" + name
                        if script == "base64 -w0 " + shlex.quote(path):
                            return 0, base64.b64encode(
                                (folder / name).read_bytes()).decode("ascii"), ""
                    return 0, "", ""

            remote = FileRemote(remote_root)
            chat, calls = assist_chat()
            document = pipeline._run_firmagent_assist_remote(
                remote, remote_root,
                {"records": [{"folder": "sub_1", "status": "negative"}]},
                chat, tmp / "out", max_folders=1, max_candidates=1,
                include_taint=True, log=lambda *args: None)
            self.assertEqual(document["mode"], "ssh-host-copy")
            self.assertFalse(document["verified"])
            self.assertEqual(document["counts"]["candidates_valid"], 1)
            self.assertEqual(len(calls), 2)
            self.assertTrue(all(call.startswith("base64 -w0 ")
                                for call in remote.calls))
            copied = tmp / "out" / "firmagent-assist" / "sub_1"
            self.assertTrue((copied / "dynamic.json").is_file())
            self.assertTrue((copied / "report.json").is_file())
            self.assertTrue((copied / "poc-assist.json").is_file())

    def test_local_pipeline_can_run_post_dynamic_assist(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg = tmp / "config.json"
            cfg.write_text("{}", encoding="utf-8")
            reports = tmp / "reports"
            write_assist_folder(reports)
            chat, calls = assist_chat()
            with patch.object(
                    pipeline.runner, "discover_runtime_adapter",
                    return_value={"status": "adapter_proposed",
                                  "staged": {"facts": {}},
                                  "adapter": {"actions": []}}), \
                    patch.object(
                        pipeline.runner, "run_new_firmware_with_repair",
                        return_value={
                            "stage": "dynamic_done",
                            "accepted_adapter": {"actions": []},
                            "records": [{"folder": "sub_1",
                                         "status": "negative"}],
                            "record_count": 1, "positive_count": 0,
                        }):
                result = pipeline.run_local_pipeline(
                    str(tmp / "rootfs"), str(reports),
                    str(tmp / "rootfs/httpd"), str(cfg),
                    outdir=str(tmp / "out"),
                    acceptance=[{"kind": "http_status", "status": 200}],
                    hints=[], chat=chat, evidence_dir=str(tmp / "none"),
                    firmagent_assist=True,
                    firmagent_assist_max_folders=1,
                    firmagent_assist_max_candidates=1)
            self.assertEqual(result["stage"], "dynamic_done")
            self.assertEqual(result["firmagent_assist"]["counts"]
                             ["candidates_valid"], 1)
            self.assertEqual(len(calls), 2)
            self.assertTrue((tmp / "out" / "firmagent-assist.json").is_file())
            self.assertTrue((reports / "sub_1" / "poc-assist.json").is_file())


class FakeRemote:
    def __init__(self):
        self.calls = []

    def run(self, script, timeout=420):
        self.calls.append(script)
        if "cat /tmp/mango-new-firmware-dynamic.json" in script:
            return 0, json.dumps({
                "stage": "dynamic_done", "record_count": 1,
                "positive_count": 0, "records": [],
                "positive_functions": [], "note": "discovery only",
                "run_conditions": {
                    "schema": "mango-run-conditions/1",
                    "canonical": {
                        "tier": "qemu-user-chroot", "arch": "arm",
                        "binary_sha256": "abc", "adapter_sha256": "",
                        "service": {"host": "127.0.0.1", "port": 80},
                        "dynamic": {}, "auth": {}, "runtime": {},
                        "init_probe": {}, "inputs": {},
                    },
                    "digest": "old", "missing": [],
                }}), ""
        if "cat /tmp/mango-new-firmware-adapter-result.json" in script:
            return 0, json.dumps({"status": "accepted", "history": []}), ""
        return 0, "", ""


class TestSSHPipeline(unittest.TestCase):
    def test_accepted_adapter_reaches_remote_dynamic(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg = tmp / "config.json"
            cfg.write_text("{}", encoding="utf-8")
            fake_remote = FakeRemote()
            captured = {}

            class FakeLoop:
                def __init__(self, rootfs, staged, adapter, chat, **kw):
                    captured["loop_kw"] = kw
                    captured["loop_rootfs"] = rootfs

                def run(self):
                    return {"status": "accepted", "rounds": 1,
                            "elapsed_s": 0.1, "adapter": {"actions": []},
                            "trace": []}

            acceptance = [{"kind": "http_status", "status": 200}]
            with patch.object(
                    pipeline.runner, "discover_runtime_adapter",
                    return_value={"status": "adapter_proposed",
                                  "staged": {"facts": {}},
                                  "adapter": {"actions": []}}), \
                    patch.object(pipeline, "SSHRemote",
                                 return_value=fake_remote), \
                    patch("mango.dynamic.repair_loop.AutoRepairLoop", FakeLoop):
                result = pipeline.run_ssh_pipeline(
                    str(tmp / "rootfs"), "/remote/rootfs",
                    "/remote/reports", "/remote/rootfs/httpd", str(cfg),
                    outdir=str(tmp / "out"), ssh_target="u@host",
                    remote_repo="/remote/repo", sudo_password="pw",
                    acceptance=acceptance, hints=[], chat=object(),
                    init_probe_timeout=3.5, init_probe_settle=0.25,
                    init_probe_max_commands=3, init_probe_wait_timeout=7.0,
                    init_probe_wrapper_timeout=90.0,
                    capture_log="/tmp/remote-httpd.log")

            self.assertEqual(result["stage"], "dynamic_done")
            self.assertEqual(result["pipeline"]["mode"], "ssh")
            self.assertEqual(result["runtime_repair"]["status"], "accepted")
            self.assertIs(captured["loop_kw"]["acceptance"], acceptance)
            self.assertEqual(captured["loop_kw"]["probe_rootfs"],
                             str(tmp / "rootfs"))
            self.assertTrue(callable(captured["loop_kw"]["attempt_fn"]))
            self.assertTrue(captured["loop_kw"]["init_runtime_probe"])
            self.assertTrue(callable(captured["loop_kw"]["init_probe_fn"]))
            self.assertEqual(captured["loop_kw"]["service_binaries"],
                             ["/httpd"])
            self.assertEqual(captured["loop_kw"]["init_probe_timeout"], 3.5)
            self.assertEqual(captured["loop_kw"]["init_probe_settle"], 0.25)
            self.assertEqual(captured["loop_kw"]["init_probe_max_commands"], 3)
            self.assertEqual(
                captured["loop_kw"]["init_probe_wait_timeout"], 7.0)
            self.assertEqual(
                result["run_conditions"]["canonical"]["init_probe"], {
                    "timeout": 3.5,
                    "settle": 0.25,
                    "max_commands": 3,
                    "wait_timeout": 7.0,
                    "wrapper_timeout": 90.0,
                })
            self.assertTrue(any(
                "--capture-log" in script
                and "/tmp/remote-httpd.log" in script
                for script in fake_remote.calls))
            dynamic = result["run_conditions"]["canonical"]["dynamic"]
            self.assertTrue(dynamic["capture_log_enabled"])
            self.assertEqual(dynamic["capture_log_path"],
                             "/tmp/remote-httpd.log")
            self.assertTrue(any(
                "mango.dynamic.new_firmware_runner" in s and
                "/remote/rootfs" in s and "--assume-live" in s
                for s in fake_remote.calls))
            self.assertTrue((tmp / "out" / "accepted-adapter.json").is_file())
            self.assertTrue((tmp / "out" / "result.json").is_file())

    def test_remote_dynamic_forwards_strict_and_coverage_flags(self):
        fake_remote = FakeRemote()
        pipeline._remote_dynamic(
            fake_remote, remote_rootfs="/remote/rootfs",
            reports="/remote/reports", binary="/remote/rootfs/httpd",
            accepted_adapter={"actions": []}, remote_repo="/remote/repo",
            password="pw", host="127.0.0.1", port=80, arch="arm",
            timeout=4.0, max_payloads=6, auto_endpoint=True,
            dynamic_timeout=300, use_support_profile=False,
            coverage_feedback=True, service_identity_gate=True,
            service_identity_record=True,
            capture_log="/tmp/remote-service.log", log=lambda *a: None)
        self.assertTrue(any(
            "mango.dynamic.new_firmware_runner" in s
            and "--no-support-profile" in s
            and "--coverage-feedback" in s
            and "--service-identity-gate" in s
            and "--service-identity-record" in s
            and "--capture-log /tmp/remote-service.log" in s
            for s in fake_remote.calls))

    def test_remote_init_probe_forwards_snapshot_and_reads_result(self):
        class InitRemote:
            def __init__(self):
                self.calls = []

            def run(self, script, timeout=420):
                self.calls.append(script)
                if "cat /tmp/mango-new-firmware-init-probe.json" in script:
                    return 0, json.dumps({
                        "schema": "mango-init-runtime/1",
                        "status": "observed",
                        "plan": {"mode": "inittab"},
                        "steps": [],
                        "final_runtime": {"processes": [], "listeners": []},
                    }), ""
                return 0, "", ""

        remote = InitRemote()
        probe = pipeline._make_remote_init_probe(
            remote, remote_rootfs="/remote/rootfs",
            remote_repo="/remote/repo", password="pw",
            timeout=180, settle=0.5, max_commands=4, probe_timeout=3.5,
            log=lambda *a: None)
        result = probe(
            wait_for=[{"kind": "port", "port": 8080,
                       "host": "192.168.0.1",
                       "expected_binaries": ["/usr/sbin/httpd"]}],
            wait_timeout=7.5)
        self.assertEqual(result["status"], "observed")
        joined = "\n".join(remote.calls)
        self.assertIn("mango.dynamic.init_runtime", joined)
        self.assertIn("--snapshot", joined)
        self.assertIn("/remote/rootfs.snapshot", joined)
        self.assertIn("--wait-port 8080", joined)
        self.assertIn("--wait-host 192.168.0.1", joined)
        self.assertIn("--wait-timeout 7.5", joined)
        self.assertIn("--wait-binary /usr/sbin/httpd", joined)
        self.assertIn("--timeout 3.5", joined)
        self.assertIn("--settle 0.5", joined)
        self.assertIn("--max-commands 4", joined)

    def test_remote_attempt_runs_adapter_executor_with_snapshot(self):
        fake_remote = FakeRemote()
        attempt = pipeline._make_remote_attempt(
            fake_remote, remote_rootfs="/remote/rootfs",
            remote_repo="/remote/repo", password="pw",
            attempt_timeout=10, log=lambda *a: None)
        result = attempt({"actions": []})
        self.assertEqual(result["status"], "accepted")
        self.assertTrue(any(
            "mango.dynamic.adapter_executor" in s and "--snapshot" in s
            for s in fake_remote.calls))
        self.assertTrue(any("--timeout 30" in s
                            for s in fake_remote.calls))


class TestRemoteDynamicFailure(unittest.TestCase):
    def test_nonzero_rc_does_not_reuse_stale_result(self):
        class BadRemote:
            def run(self, script, timeout=420):
                if "tail -80 /tmp/mango-new-firmware-dynamic.log" in script:
                    return 0, "ValueError: one_shot", ""
                if "cat /tmp/mango-new-firmware-dynamic.json" in script:
                    return 0, json.dumps({"stage": "dynamic_done",
                                          "record_count": 2}), ""
                return 0, "RC=1\n", ""

        result = pipeline._remote_dynamic(
            BadRemote(), remote_rootfs="/rr", reports="/rr/reports",
            binary="/rr/httpd", accepted_adapter={"actions": []},
            remote_repo="/repo", password="pw", host="127.0.0.1", port=80,
            arch="arm", timeout=4.0, max_payloads=6, auto_endpoint=True,
            dynamic_timeout=300, log=lambda *a: None)
        self.assertEqual(result["stage"], "dynamic_remote_failed")
        self.assertEqual(result["remote_rc"], 1)
        self.assertIn("one_shot", result["remote_log_tail"])

    def test_remote_attempt_missing_result_is_remote_error(self):
        class MissingRemote:
            def __init__(self):
                self.calls = []

            def run(self, script, timeout=420):
                self.calls.append(script)
                if "cat /tmp/mango-new-firmware-adapter-result.json" in script:
                    return 1, "", "No such file"
                return 0, "ADAPTER_WRITE_FAILED\n", ""

        fake = MissingRemote()
        attempt = pipeline._make_remote_attempt(
            fake, remote_rootfs="/remote/rootfs",
            remote_repo="/remote/repo", password="pw",
            attempt_timeout=10, log=lambda *a: None)
        result = attempt({"actions": []})
        self.assertEqual(result["status"], "remote_error")
        self.assertTrue(any("ADAPTER_WRITE_FAILED" in s
                            for s in fake.calls))
        self.assertTrue(any("rm -f" in s and "mango-new-firmware-adapter.json" in s
                            for s in fake.calls))

    def test_local_cli_forwards_init_probe_settings(self):
        captured = {}

        def fake_local(*args, **kwargs):
            captured.update(kwargs)
            return {"stage": "dynamic_done", "record_count": 0,
                    "positive_count": 0}

        with patch.object(pipeline, "run_local_pipeline", fake_local), \
                patch.object(pipeline, "run_ssh_pipeline",
                             side_effect=AssertionError("ssh not expected")):
            code = pipeline.main([
                "--rootfs", "/r", "--reports", "/reports", "--binary", "/httpd",
                "--config", "/config.json", "--outdir", "/out",
                "--init-probe-timeout", "3.5",
                "--init-probe-settle", "0.5",
                "--init-probe-max-commands", "4",
                "--init-probe-wait-timeout", "9.0",
                "--capture-log", "/tmp/service.log",
            ])
        self.assertEqual(code, 0)
        self.assertEqual(captured["init_probe_timeout"], 3.5)
        self.assertEqual(captured["init_probe_settle"], 0.5)
        self.assertEqual(captured["init_probe_max_commands"], 4)
        self.assertEqual(captured["init_probe_wait_timeout"], 9.0)
        self.assertEqual(captured["capture_log"], "/tmp/service.log")

    def test_ssh_cli_forwards_custom_init_probe_settings(self):
        captured = {}

        def fake_ssh(*args, **kwargs):
            captured.update(kwargs)
            return {"stage": "dynamic_done", "record_count": 0,
                    "positive_count": 0}

        with patch.object(pipeline, "run_ssh_pipeline", fake_ssh), \
                patch.object(pipeline, "run_local_pipeline",
                             side_effect=AssertionError("local not expected")):
            code = pipeline.main([
                "--rootfs", "/r", "--reports", "/reports",
                "--binary", "/httpd", "--config", "/config.json",
                "--ssh-target", "user@host",
                "--init-probe-timeout", "3.5",
                "--init-probe-settle", "0.5",
                "--init-probe-max-commands", "4",
                "--init-probe-wait-timeout", "9.0",
                "--capture-log", "/tmp/remote-service.log",
            ])
        self.assertEqual(code, 0)
        self.assertEqual(captured["init_probe_timeout"], 3.5)
        self.assertEqual(captured["init_probe_settle"], 0.5)
        self.assertEqual(captured["init_probe_max_commands"], 4)
        self.assertEqual(captured["init_probe_wait_timeout"], 9.0)
        self.assertEqual(captured["capture_log"], "/tmp/remote-service.log")


if __name__ == "__main__":
    unittest.main()
