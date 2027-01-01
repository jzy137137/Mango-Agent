import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from mango.dynamic import rpc_runner


class TestRpcRunner(unittest.TestCase):
    def test_login_uses_challenge_alg_salt_nonce_and_does_not_return_password(self):
        calls = []

        def post(payload):
            calls.append(payload)
            if payload["method"] == "challenge":
                return {"http_status": 200,
                        "json": {"result": {"alg": 1, "salt": "s",
                                            "nonce": "n"}}}
            return {"http_status": 200,
                    "json": {"result": {"username": "root", "sid": "sid123"}}}

        with patch.object(rpc_runner, "_password_hash",
                          return_value="$1$s$hash") as hasher:
            meta = rpc_runner.login("127.0.0.1", 80, "/rpc", "root",
                                    "testpass", post=post)
        self.assertEqual(hasher.call_args.args, (1, "s", "testpass"))
        expected = hashlib.sha256(b"root:$1$s$hash:n").hexdigest()
        self.assertEqual(calls[1]["params"]["hash"], expected)
        self.assertEqual(meta["algorithm"], 1)
        self.assertEqual(meta["sid_present"], True)
        self.assertEqual(meta["sid_length"], 6)
        self.assertEqual(meta.pop("sid"), "sid123")
        self.assertNotIn("sid", meta)
        self.assertNotIn("testpass", str(meta))

    def test_candidate_baseline_and_marker_probe(self):
        with tempfile.TemporaryDirectory() as tmp:
            rootfs = Path(tmp)
            marker = rootfs / "tmp" / "marker"
            marker.parent.mkdir(parents=True)

            def post(payload):
                args = payload["params"][3]
                if args.get("inject"):
                    marker.write_text("", encoding="utf-8")
                return {"http_status": 200,
                        "json": {"result": []}, "body_text": '{"result":[]}'}

            candidate = {
                "id": "R082",
                "object": "ui",
                "method": "update_langs",
                "baseline": {"name": "legit", "args": {"enable": False},
                             "marker_path": "/tmp/marker",
                             "wait_marker_s": 0},
                "probes": [
                    {"name": "inject", "args": {"inject": True},
                     "marker_path": "/tmp/marker", "wait_marker_s": 0,
                     "observe_paths": ["/tmp/marker"]},
                ],
            }
            result = rpc_runner.run_candidate(
                rootfs, "127.0.0.1", 80, "/rpc", "sid", candidate,
                post=post)
        self.assertEqual(result["verdict"], "dynamic_confirmed")
        self.assertTrue(result["positive"])
        self.assertEqual(result["baseline"]["verdict"], "baseline_ok")
        self.assertFalse(result["baseline"]["marker"]["observed"])
        self.assertTrue(result["probes"][0]["marker"]["observed"])
        self.assertEqual(result["probes"][0]["verdict"], "dynamic_confirmed")
        self.assertTrue(result["probes"][0]["observed"]["paths"][0]["exists"])

    def test_candidate_requires_object_and_method(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(rpc_runner.RpcError):
                rpc_runner.run_candidate(
                    Path(tmp), "127.0.0.1", 80, "/rpc", "sid",
                    {"id": "bad", "baseline": {"name": "x", "args": {}}},
                    post=lambda payload: {})

    def test_listener_identity_requires_listener_in_target_rootfs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with patch("mango.dynamic.runtime_env.listener_pids",
                       return_value=[111, 222]), \
                    patch.object(rpc_runner.os.path, "realpath",
                                 side_effect=lambda value: (
                                     str(root) if value.endswith("111/root")
                                     else "/other/root")):
                identity = rpc_runner._listener_identity(80, root)
        self.assertTrue(identity["verified"])
        self.assertEqual(identity["pids"], [111, 222])
        self.assertEqual(identity["roots"]["111"], str(root))
        self.assertEqual(identity["roots"]["222"], "/other/root")


if __name__ == "__main__":
    unittest.main()
