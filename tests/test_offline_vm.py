import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from mango.observation import offline_vm


class TestOfflineVm(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.vbox = self.base / "VBoxManage.exe"
        self.vbox.write_text("", encoding="utf-8")
        self.config = self.base / "vm.json"
        self.config.write_text(json.dumps({
            "driver": "virtualbox", "vm": "TestVM",
            "vboxmanage": str(self.vbox), "guest_user": "tester",
            "password_env": "MANGO_TEST_VM_PASS",
            "guest_tempdir": "/tmp",
            "root_command": ["/bin/sh", "/tmp/vmsudo"],
            "session_delay_seconds": 0,
        }), encoding="utf-8")
        self.bundle = self.base / "fake-bundle.tar.gz"
        self.bundle.write_bytes(b"bundle")
        self.folder = self.base / "study"
        self.folder.mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def test_auto_roundtrip_runs_upload_run_download(self):
        calls = []

        def fake_call(self, tail, label):
            calls.append((label, tail))
            if tail[0] == "copyfrom":
                Path(tail[-1]).write_bytes(b"result")
            return subprocess.CompletedProcess(args=[], returncode=0,
                                               stdout="", stderr="")

        def fake_pack(folder, **kwargs):
            return {"bundle_id": "obs-test-bundle", "bundle": str(self.bundle),
                    "bundle_sha256": "0" * 64}

        def fake_attach(folder, result_path, log=None):
            return {"status": "attached", "stored": str(folder / "stored.tar.gz")}

        with patch.dict(os.environ, {"MANGO_TEST_VM_PASS": "secret"}), \
                patch.object(offline_vm._Guest, "call", new=fake_call), \
                patch.object(offline_vm.offline, "pack_bundle", side_effect=fake_pack), \
                patch.object(offline_vm.offline, "attach_result", side_effect=fake_attach):
            result = offline_vm.auto_roundtrip(
                self.folder, vm_config=str(self.config), log=lambda *_: None)
        self.assertEqual(result["status"], "attached")
        self.assertEqual(result["bundle_id"], "obs-test-bundle")
        self.assertEqual([label for label, _ in calls],
                         ["upload bundle", "run offline bundle", "download result"])
        run_tail = calls[1][1]
        command = run_tail[-1]
        self.assertIn("run.sh --doctor", command)
        self.assertIn("run.sh --work /tmp/obs-test-bundle-runwork", command)
        self.assertIn("--out /tmp/obs-test-bundle-result.tar.gz", command)
        self.assertIn("/bin/sh /tmp/vmsudo", command)
        self.assertIn("tar -xzf", command)
        self.assertIn("copyto", calls[0][1][0])
        self.assertIn("copyfrom", calls[2][1][0])

    def test_guest_call_retries_starting_session(self):
        guest = offline_vm._Guest({
            "vboxmanage": str(self.vbox), "vm": "TestVM", "guest_user": "tester",
            "password": "secret", "guest_tempdir": "/tmp",
            "session_delay_seconds": 0, "timeout_seconds": 10,
            "root_command": ["sudo", "-n"],
        }, lambda *_: None)
        first = subprocess.CompletedProcess([], 1, "", "Error starting guest session")
        second = subprocess.CompletedProcess([], 0, "ok", "")
        with patch.object(offline_vm.subprocess, "run",
                          side_effect=[first, second]) as run:
            result = guest.call(["run"], "test")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(run.call_count, 2)


if __name__ == "__main__":
    unittest.main()
