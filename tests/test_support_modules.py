import tempfile
import unittest
from pathlib import Path

from mango.evaluation import fwbench
from mango.observation import health
from mango.observation import observation
from mango.rules import verdict


class TestVerdict(unittest.TestCase):
    def test_static_candidate_is_not_confirmed(self):
        self.assertEqual(verdict.classify(True), verdict.CANDIDATE)
        self.assertEqual(verdict.classify(True, cve_status="matched"), verdict.CVE_APPLICABLE)
        self.assertEqual(verdict.classify(True, review_status="contradicted"),
                         verdict.EXCLUDED)
        self.assertEqual(verdict.classify(True, observed=True), verdict.OBSERVED)
        self.assertEqual(verdict.classify(False), verdict.NOT_ANALYZED)

    def test_summary(self):
        counts = verdict.summarize([{"verdict": "candidate"}, {"verdict": "excluded"}])
        self.assertEqual(counts["candidate"], 1)
        self.assertEqual(counts["excluded"], 1)


class TestHealth(unittest.TestCase):
    def test_summary_reports_gaps(self):
        summary = health.build({"address": "0x1", "analysis_status": "chains_extracted",
                                "flow": {"chains": []}, "reviews": []}, {"decision": "filtered"})
        self.assertIn("no_chain", summary["limits"])
        self.assertIn("端点", health.render_markdown(summary))


class TestObservation(unittest.TestCase):
    def test_build_verify_attach(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "src"
            source.mkdir()
            (source / "syslog.txt").write_text("boot\n", encoding="utf-8")
            pack = Path(tmp) / "obs.zip"
            observation.build(source, pack, "run-1", "bundle-1")
            self.assertTrue(observation.verify(pack)["ok"])
            self.assertEqual(observation.attach(pack, "run-1")["status"], "attached")
            self.assertEqual(observation.attach(pack, "run-2")["status"], "rejected")

    def test_hash_mismatch_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "src"
            source.mkdir()
            (source / "a.txt").write_text("x", encoding="utf-8")
            pack = Path(tmp) / "obs.zip"
            observation.build(source, pack, "run-1")
            import zipfile
            replacement = Path(tmp) / "bad.zip"
            with zipfile.ZipFile(pack) as src, zipfile.ZipFile(replacement, "w") as dst:
                for item in src.infolist():
                    data = src.read(item.filename)
                    if item.filename.startswith("payload/"):
                        data = b"tampered"
                    dst.writestr(item.filename, data)
            self.assertEqual(observation.verify(replacement)["reason"], "hash_mismatch")


class TestFwBench(unittest.TestCase):
    def test_counts(self):
        cases = [{"address": "0x1", "sink": "strcpy", "source_api": "websGetVar",
                  "status": "weak"}]
        labels = [{"address": "0x1", "sink": "strcpy", "source_api": "websGetVar",
                   "function": "f", "verdict": "keep"}]
        result = fwbench.evaluate(cases, labels)
        self.assertEqual(result["counts"], {"TP": 1})
        self.assertEqual(result["precision"], 1.0)


if __name__ == "__main__":
    unittest.main()
