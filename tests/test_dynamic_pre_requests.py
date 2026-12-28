import json
import tempfile
import unittest
from pathlib import Path
from urllib.parse import urlencode

from mango.dynamic import dynamic_pre_requests as pre


class TestPreRequestValidation(unittest.TestCase):
    def test_fields_render_value_and_source_param(self):
        doc = pre.validate({
            "schema": pre.SCHEMA,
            "steps": [{"method": "POST", "path": "/goform/setcfm",
                       "fields": {"save": "1", "name0": "{{source_param}}",
                                  "value0": "{{value}}"}}],
        })
        req = {"function": "formX", "sink": "strcpy", "sink_category": "bof",
               "param": "wanMTU", "value": "A&B", "path": "/goform/AdvSetMacMtuWan"}
        got = pre.build_requests(doc, req, host="127.0.0.1", port=80)
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["path"], "/goform/setcfm")
        self.assertEqual(got[0]["body"],
                         urlencode({"save": "1", "name0": "wanMTU",
                                    "value0": "A&B"}))
        self.assertEqual(got[0]["headers"]["Content-Length"],
                         str(len(got[0]["body"].encode())))
        self.assertEqual(got[0]["headers"]["Host"], "127.0.0.1:80")

    def test_q_suffix_is_url_encoded(self):
        doc = pre.validate({"steps": [{"path": "/x", "body": "v={{value_q}}"}]})
        got = pre.build_requests(doc, {"value": "A&B", "param": "p"},
                                 host="h", port=80)
        self.assertTrue(got[0]["body"].startswith("v=A%26B"))

    def test_dhmapi_without_login_adds_fresh_api_auth(self):
        seq = pre.validate({"steps": [{
            "method": "POST", "path": "/DHMAPI/",
            "body": "<Login/>",
            "headers": {"API-ACTION": "Login"},
            "dhmapi_without_login": "Login",
        }]})
        got = pre.build_requests(
            seq, {"function": "f", "param": "filename", "value": "x"},
            host="192.168.0.1", port=80)
        auth = got[0]["headers"].get("API-AUTH", "")
        self.assertTrue(auth)
        self.assertIn(" ", auth)

    def test_invalid_document_is_rejected(self):
        for bad in ({"steps": []}, {"steps": [{"path": "relative"}]},
                    {"steps": [{"path": "/x", "body": "a", "fields": {"a": "b"}}]}):
            with self.assertRaises(pre.PreRequestError):
                pre.validate(bad)

    def test_load_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "seq.json"
            path.write_text(json.dumps({"schema": pre.SCHEMA, "steps": [
                {"path": "/x", "body": "{{value}}"}]}), encoding="utf-8")
            doc = pre.load_file(path)
            self.assertEqual(doc["schema"], pre.SCHEMA)
            self.assertEqual(doc["steps"][0]["path"], "/x")

    def test_scope_defaults_to_per_request_and_accepts_chain(self):
        default = pre.validate({"steps": [{"path": "/x"}]})
        self.assertEqual(default["scope"], "per_request")
        chained = pre.validate({"scope": "chain",
                                "steps": [{"path": "/login/Auth"}]})
        self.assertEqual(chained["scope"], "chain")
        with self.assertRaises(pre.PreRequestError):
            pre.validate({"scope": "everything",
                          "steps": [{"path": "/x"}]})


if __name__ == "__main__":
    unittest.main()
