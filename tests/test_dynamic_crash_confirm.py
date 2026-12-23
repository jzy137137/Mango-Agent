"""Unit tests for the dynamic_crash repeat-confirmation stage."""
import json
import tempfile
import unittest
from pathlib import Path

from mango.dynamic import crash_confirm


def attempt(verdict, *, control="no-crash", env_broken=False, error=None):
    if error:
        return {"error": error, "verdicts": {}, "control": None}
    values = {"dynamic_confirmed": 0, "dynamic_crash": 0,
              "dynamic_unverified": 0, "dynamic_no_crash": 0}
    values[verdict] = 1
    return {"verdicts": values, "counts": {}, "control": control,
            "env_broken": env_broken, "crash_rows": []}


class TestClassifyAttempts(unittest.TestCase):
    def test_reproducible_when_all_crash(self):
        got = crash_confirm.classify_attempts(
            [attempt("dynamic_crash") for _ in range(3)], 3)
        self.assertEqual(got, "reproducible_crash")

    def test_intermittent_when_only_some_crash(self):
        got = crash_confirm.classify_attempts(
            [attempt("dynamic_crash"), attempt("dynamic_unverified"),
             attempt("dynamic_crash")], 3)
        self.assertEqual(got, "intermittent_crash")

    def test_unreproducible_when_all_clean_no_crash(self):
        got = crash_confirm.classify_attempts(
            [attempt("dynamic_no_crash") for _ in range(3)], 3)
        self.assertEqual(got, "unreproducible")

    def test_unverified_not_counted_as_clean(self):
        got = crash_confirm.classify_attempts(
            [attempt("dynamic_unverified") for _ in range(2)], 2)
        self.assertEqual(got, "unverified")

    def test_bad_control_or_error_is_inconclusive(self):
        self.assertEqual(crash_confirm.classify_attempts(
            [attempt("dynamic_crash", control="crash")], 1), "inconclusive")
        self.assertEqual(crash_confirm.classify_attempts(
            [attempt("dynamic_crash", env_broken=True)], 1), "inconclusive")
        self.assertEqual(crash_confirm.classify_attempts(
            [attempt("dynamic_crash", error="boom")], 1), "inconclusive")

    def test_repeats_must_match_attempt_count(self):
        with self.assertRaises(ValueError):
            crash_confirm.classify_attempts([], 1)


class TestConfirmFolder(unittest.TestCase):
    def _folder(self, tmp):
        folder = Path(tmp) / "study"
        folder.mkdir()
        report = {
            "function": "formCrash", "address": "0x1000",
            "flow": {"chains": [{}, {}, {}, {"source_param": "x"}]},
            "dynamic_queue": [
                {"chain_index": 2, "function": "formCrash",
                 "source_param": "other", "sink": "strcpy"},
                {"chain_index": 3, "function": "formCrash",
                 "source_param": "x", "sink": "strcat"},
            ],
            "binary": "/vm/webs", "binary_sha256": "abc",
        }
        dynamic = {
            "measurements": {
                "binary": "/vm/webs", "rootfs": "/vm/rootfs", "arch": "mipsel",
                "host": "127.0.0.1", "port": 80, "cmd": "true", "check": "/x",
                "max_payloads": 6, "timeout": 4.0, "one_shot": False,
                "retry_on_error": True, "bootstrap_path": None,
            },
            "results": [
                {"chain_index": 2, "function": "formCrash", "verdict": "dynamic_crash",
                 "source_param": "other", "sink": "strcpy"},
                {"chain_index": 3, "function": "formCrash", "verdict": "dynamic_no_crash",
                 "source_param": "x", "sink": "strcat"},
            ],
        }
        (folder / "report.json").write_text(json.dumps(report), encoding="utf-8")
        (folder / "dynamic.json").write_text(json.dumps(dynamic), encoding="utf-8")
        return folder

    def test_repeats_only_the_crash_chain_and_records_intermittent(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = self._folder(tmp)
            calls = []

            def runner(work, config, **kwargs):
                calls.append((work, config, kwargs))
                rep = len(calls)
                verdict = "dynamic_crash" if rep in (1, 3) else "dynamic_unverified"
                return {"verdicts": {verdict: 1}, "counts": {},
                        "control": {"status": "no-crash"}, "env_broken": False,
                        "results": []}

            summary = crash_confirm.confirm_folder(
                folder, repeats=3, config={"dummy": True}, runner=runner,
                auth="admin:1234", one_shot=False)

            self.assertEqual(summary["schema"], crash_confirm.SCHEMA)
            self.assertEqual(len(calls), 3)
            for work, config, kwargs in calls:
                narrow = json.loads((work / "report.json").read_text(encoding="utf-8"))
                self.assertEqual([x["chain_index"] for x in narrow["dynamic_queue"]], [2])
                self.assertEqual(kwargs["binary"], "/vm/webs")
                self.assertEqual(kwargs["rootfs"], "/vm/rootfs")
                self.assertEqual(kwargs["auth"], "admin:1234")
                self.assertFalse(kwargs["one_shot"])
            item = summary["chains"][0]
            self.assertEqual(item["chain_index"], 2)
            self.assertEqual(item["crash_attempts"], 2)
            self.assertEqual(item["outcome"], "intermittent_crash")
            self.assertEqual(summary["counts"]["intermittent_crash"], 1)
            self.assertTrue((folder / "crash_confirm.json").is_file())
            self.assertIn("intermittent_crash", (folder / "crash_confirm.md").read_text(
                encoding="utf-8"))
            dynamic = json.loads((folder / "dynamic.json").read_text(encoding="utf-8"))
            crash = next(x for x in dynamic["results"] if x["chain_index"] == 2)
            stable = next(x for x in dynamic["results"] if x["chain_index"] == 3)
            self.assertEqual(crash["crash_stability"]["outcome"], "intermittent_crash")
            self.assertEqual(crash["crash_stability"]["repeats"], 3)
            self.assertNotIn("crash_stability", stable)
            self.assertTrue(dynamic["crash_confirmation"]["complete"])
            self.assertEqual(dynamic["crash_confirmation"]["repeats"], 3)
            self.assertEqual(dynamic["verdicts_after_crash_confirm"]["intermittent_crash"], 1)
            self.assertEqual(dynamic["verdicts_after_crash_confirm"]["dynamic_no_crash"], 1)
            # Original static report is not modified by this stage.
            original = json.loads((folder / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(len(original["dynamic_queue"]), 2)

    def test_only_can_select_none_and_raise(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = self._folder(tmp)
            with self.assertRaises(ValueError):
                crash_confirm.confirm_folder(folder, only="does-not-exist")

    def test_pre_request_sequence_is_carried_into_repeats(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = self._folder(tmp)
            dynamic = json.loads((folder / "dynamic.json").read_text(encoding="utf-8"))
            seq = {"steps": [{"method": "POST", "path": "/goform/setcfm",
                              "body": "save=1&name0=wans.flag&value0=2"}]}
            dynamic["measurements"]["pre_requests"] = seq
            (folder / "dynamic.json").write_text(json.dumps(dynamic), encoding="utf-8")
            seen = []

            def runner(work, config, **kwargs):
                seen.append(kwargs.get("pre_requests"))
                return {"verdicts": {"dynamic_crash": 1}, "counts": {},
                        "control": {"status": "no-crash"}, "env_broken": False,
                        "results": []}

            summary = crash_confirm.confirm_folder(
                folder, repeats=2, config={"dummy": True}, runner=runner)
            self.assertEqual(summary["chains"][0]["outcome"], "reproducible_crash")
            self.assertEqual(seen, [seq, seq])

    def test_missing_dynamic_precondition(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "study"; folder.mkdir()
            (folder / "report.json").write_text("{}", encoding="utf-8")
            with self.assertRaises(ValueError):
                crash_confirm.confirm_folder(folder)


if __name__ == "__main__":
    unittest.main()
