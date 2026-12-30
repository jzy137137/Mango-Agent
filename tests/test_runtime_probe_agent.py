import tempfile
import unittest
from pathlib import Path

from mango.dynamic.runtime_probe_agent import (
    M32_MODE_OFFSET, M32_MODE_ORIGINAL, _asus_ac68u_hints, _m32_dhmapi_hints,
    probe_runtime_profile,
)
from tests.test_elf_dependencies import _make_elf


class TestRuntimeProbeAgent(unittest.TestCase):
    def test_probe_derives_tenda_like_preconditions(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "bin").mkdir()
            (root / "etc_ro").mkdir()
            (root / "webroot_ro").mkdir()
            (root / "etc_ro/init.d").mkdir(parents=True)
            (root / "etc_ro/init.d/rcS").write_text(
                "#!/bin/sh\ncp -rf /etc_ro/* /etc/\ncp -rf /webroot_ro/* /webroot/\n"
                "cfmd &\nlogserver &\n", encoding="utf-8")
            (root / "bin/cfmd").write_bytes(b"cfmd\x00/var/cfm_socket\x00")
            (root / "bin/httpd").write_bytes(b"httpd\x00killall -9 cfmd\x00")
            (root / "etc_ro/smb.conf").write_text("interfaces = lo br0\n",
                                                    encoding="utf-8")
            (root / "webroot_ro/status.txt").write_text(
                '"lan":"192.168.0.1"\n', encoding="utf-8")
            out = probe_runtime_profile(
                root, {"service_script": "etc_ro/init.d/rcS"}, {})
            self.assertEqual(out["status"], "profile_proposed")
            kinds = [s["kind"] for s in out["profile"]["probe_steps"]]
            self.assertIn("copy_tree", kinds)
            self.assertIn("ensure_dummy_interface", kinds)
            self.assertIn("wait_path", kinds)
            self.assertIn("start_process", kinds)
            self.assertIn("wait_port", kinds)
            self.assertIn("http_request", kinds)
            self.assertIn("bin/cfmd", out["profile"]["signature"])
            self.assertIn("bin/httpd", out["profile"]["signature"])

    def test_probe_detects_boa_and_mtdblocks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "bin").mkdir()
            (root / "etc.tmp/init.d").mkdir(parents=True)
            (root / "dev").mkdir()
            (root / "etc").mkdir()
            (root / "bin/webs").write_bytes(b"Boa server root")
            (root / "etc/profile").write_text(
                "cp -Rf /etc.tmp/* /etc\n", encoding="utf-8")
            (root / "web").mkdir()
            (root / "web/index1.asp").write_text("index", encoding="utf-8")
            (root / "dev/mtdblock0").write_bytes(b"flash0")
            out = probe_runtime_profile(root, {})
            kinds = [s["kind"] for s in out["profile"]["probe_steps"]]
            self.assertIn("copy_tree", kinds)
            self.assertTrue(any(s.get("args", {}).get("argv") == ["/bin/webs"]
                                for s in out["profile"]["probe_steps"]))
            self.assertIn("bin/webs", out["profile"]["signature"])

    def test_probe_adds_xmldb_daemon_when_xmldbc_failed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "usr/sbin").mkdir(parents=True)
            (root / "usr/sbin/xmldb").write_bytes(b"xmldb")
            (root / "etc/config").mkdir(parents=True)
            (root / "etc/config/image_sign").write_text("sign123\n", encoding="utf-8")
            (root / "etc/init.d").mkdir(parents=True)
            (root / "etc/init.d/S20init.sh").write_text(
                "xmldb -d -n sign123 -t\n", encoding="utf-8")
            out = probe_runtime_profile(
                root, {"service_script": "etc/init.d/rcS"},
                {"history": [{"step": {"kind": "chroot_exec",
                                        "args": {"argv": ["/bin/sh", "-c",
                                                           "xmldbc -P x"]}}}]})
            self.assertEqual(out["status"], "profile_proposed")
            starts = [s["args"]["argv"] for s in out["profile"]["probe_steps"]
                      if s["kind"] == "start_process"]
            self.assertTrue(any(a[:2] == ["/usr/sbin/xmldb", "-d"] for a in starts))
            self.assertTrue(any("/var/run/xmldb_sock" in str(s)
                                for s in out["profile"]["probe_steps"]))

    def test_probe_adds_csmanuds_prerequisite(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "usr/sbin").mkdir(parents=True)
            (root / "usr/bin").mkdir(parents=True)
            (root / "etc/init.d").mkdir(parents=True)
            (root / "usr/sbin/csmanuds").write_bytes(b"csman")
            (root / "usr/bin/httpd").write_bytes(b"httpd")
            (root / "etc/init.d/csman_server.sh").write_text(
                "#!/bin/sh\ncsmanuds -p /var/run/csman.pid\n",
                encoding="utf-8")
            out = probe_runtime_profile(root, {})
            self.assertEqual(out["status"], "profile_proposed")
            starts = [s["args"]["argv"] for s in out["profile"]["probe_steps"]
                      if s["kind"] == "start_process"]
            self.assertTrue(any(a[0] == "/usr/sbin/csmanuds" for a in starts))
            self.assertTrue(any("/tmp/csman/s" in str(s)
                                for s in out["profile"]["probe_steps"]))

    def test_probe_uses_rootfs_nvram_shim_without_copy(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "bin").mkdir()
            (root / "lib").mkdir()
            (root / "etc/init.d").mkdir(parents=True)
            (root / "bin/cfmd").write_bytes(b"cfmd\x00/var/cfm_socket\x00")
            (root / "bin/httpd").write_bytes(b"httpd\x00killall -9 cfmd\x00")
            (root / "lib/libnvram_shim.so").write_bytes(b"shim")
            (root / "etc/init.d/rcS").write_text(
                "#!/bin/sh\ncfmd &\n", encoding="utf-8")
            out = probe_runtime_profile(
                root, {"service_script": "etc/init.d/rcS"}, {})
            self.assertEqual(out["status"], "profile_proposed")
            steps = out["profile"]["probe_steps"]
            starts = [s for s in steps if s.get("kind") == "start_process"]
            cfmd = [s for s in starts
                    if (s["args"].get("argv") or [None])[0] == "/bin/cfmd"]
            self.assertTrue(cfmd)
            self.assertEqual(
                cfmd[0]["args"].get("env", {}).get("QEMU_SET_ENV"),
                "LD_PRELOAD=/lib/libnvram_shim.so")
            self.assertFalse(any(
                s.get("kind") == "copy_host_file"
                and s["args"].get("dst") == "/lib/libnvram_shim.so"
                for s in steps))

    def test_probe_accepts_nvram_asset_alias(self):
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
            out = probe_runtime_profile(
                root, {"service_script": "etc/init.d/rcS"}, {},
                asset_roots=[assets])
            profile = out["profile"]
            self.assertTrue(any(
                asset.get("dst") == "/dev/nvram"
                for asset in profile.get("host_assets") or []))
            self.assertTrue(any(
                step.get("kind") == "copy_host_file"
                and (step.get("args") or {}).get("dst") == "/dev/nvram"
                for step in profile["probe_steps"]))
            starts = [step for step in profile["probe_steps"]
                      if step.get("kind") == "start_process"]
            self.assertTrue(any(
                (step.get("args") or {}).get("env", {}).get("QEMU_SET_ENV")
                == "LD_PRELOAD=/lib/libnvram_shim.so"
                for step in starts))

    def test_probe_generates_nvram_before_host_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            (root / "bin").mkdir(parents=True)
            (root / "lib").mkdir()
            (root / "etc/init.d").mkdir(parents=True)
            (root / "webroot_ro").mkdir()
            (root / "bin/cfmd").write_bytes(
                b"cfmd\x00/var/cfm_socket\x00")
            (root / "bin/httpd").write_bytes(
                b"httpd\x00killall -9 cfmd\x00")
            (root / "lib/libnvram_shim.so").write_bytes(b"shim")
            (root / "etc/init.d/rcS").write_text(
                "#!/bin/sh\ncfmd &\n", encoding="utf-8")
            (root / "webroot_ro/nvram_default.cfg").write_text(
                "lan_ifname=br0\nhttp_passwd=\n", encoding="utf-8")
            (root / "webroot_ro/default.cfg").write_text(
                "extra_config=1\n", encoding="utf-8")
            assets = Path(tmp) / "assets"
            assets.mkdir()
            (assets / "nvram").write_bytes(b"host_only=1\x00")
            out = probe_runtime_profile(
                root, {"service_script": "etc/init.d/rcS"}, {},
                asset_roots=[assets])
            profile = out["profile"]
            generated = [
                step for step in profile["probe_steps"]
                if step.get("kind") == "write_nvram_defaults"
                and (step.get("args") or {}).get("path") == "/dev/nvram"]
            self.assertEqual(len(generated), 1)
            self.assertNotIn("text", generated[0]["args"])
            text = (root / "webroot_ro/nvram_default.cfg").read_text(
                encoding="utf-8")
            self.assertIn("lan_ifname=br0", text)
            self.assertIn("extra_config=1", (
                root / "webroot_ro/default.cfg").read_text(
                    encoding="utf-8"))
            self.assertFalse(any(
                asset.get("dst") == "/dev/nvram"
                for asset in profile.get("host_assets") or []))
            self.assertFalse(any(
                step.get("kind") == "copy_host_file"
                and (step.get("args") or {}).get("dst") == "/dev/nvram"
                for step in profile["probe_steps"]))
            self.assertTrue(any(
                "rootfs-generated NVRAM" in item
                for item in profile.get("notes") or []))

    def test_probe_proposes_symlink_for_relocated_elf_dependency(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            (root / "bin").mkdir(parents=True)
            (root / "opt/lib").mkdir(parents=True)
            (root / "bin/httpd").write_bytes(_make_elf(
                interpreter="/lib/ld.so.1", needed=("libc.so.6",)))
            (root / "opt/lib/ld.so.1").write_bytes(_make_elf(
                interpreter="", needed=()))
            (root / "opt/lib/libc.so.6").write_bytes(_make_elf(
                interpreter="", needed=()))
            out = probe_runtime_profile(root, {}, {})
            self.assertEqual(out["status"], "profile_proposed")
            profile = out["profile"]
            symlinks = {
                ((step.get("args") or {}).get("link"),
                 (step.get("args") or {}).get("target"))
                for step in profile["probe_steps"]
                if step.get("kind") == "symlink"
            }
            self.assertIn(("/lib/ld.so.1", "/opt/lib/ld.so.1"), symlinks)
            self.assertIn(("/lib/libc.so.6", "/opt/lib/libc.so.6"),
                          symlinks)
            self.assertTrue(any(
                "ELF dependency audit: 3 nodes, 2 missing"
                in item for item in out.get("evidence") or []))

    def test_probe_recognizes_sbin_httpd_server(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "sbin").mkdir()
            (root / "sbin/httpd").write_bytes(b"httpd")
            out = probe_runtime_profile(root, {}, {})
            self.assertEqual(out["status"], "profile_proposed")
            starts = [s for s in out["profile"]["probe_steps"]
                      if s.get("kind") == "start_process"]
            self.assertTrue(any(s["args"].get("argv") == ["/sbin/httpd"]
                                for s in starts))

    def test_m32_mode_patch_offset_matches_shared_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "usr/bin").mkdir(parents=True)
            data = bytearray(0x22A90)
            data[M32_MODE_OFFSET:M32_MODE_OFFSET + len(M32_MODE_ORIGINAL)] = M32_MODE_ORIGINAL
            (root / "usr/bin/httpd").write_bytes(data)
            steps = _m32_dhmapi_hints(root, "usr/bin/httpd", "192.168.0.1")
            self.assertTrue(any(s["kind"] == "patch_file" for s in steps))
            self.assertTrue(any(s.get("args", {}).get("dhmapi_without_login")
                                == "Login" for s in steps))

    def test_asus_libwlcsm_nvram_shim_hint(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            (root / "usr/sbin").mkdir(parents=True)
            (root / "lib").mkdir()
            (root / "usr/sbin/httpd").write_bytes(b"httpd")
            (root / "lib/libwlcsm.so").write_bytes(b"wlcsm")
            assets = Path(tmp) / "assets"
            assets.mkdir()
            shim = assets / "libasusnvramshim.so"
            shim.write_bytes(b"shim")
            out = probe_runtime_profile(root, {}, asset_roots=[assets])
            steps = out["profile"]["probe_steps"]
            self.assertTrue(any(s.get("kind") == "copy_host_file" and
                                s["args"]["dst"] == "/lib/libasusnvramshim.so"
                                for s in steps))
            starts = [s for s in steps if s.get("kind") == "start_process"]
            self.assertTrue(any(s["args"].get("env", {}).get("QEMU_SET_ENV")
                                == "LD_PRELOAD=/lib/libasusnvramshim.so"
                                for s in starts))

    def test_asus_ac68u_runtime_hints(self):
        import hashlib
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            (root / "usr/sbin").mkdir(parents=True)
            (root / "usr/sbin/httpd").write_bytes(b"ac68u")
            with patch("mango.dynamic.runtime_probe_agent.ASUS_AC68U_HTTPD_SHA256",
                       hashlib.sha256(b"ac68u").hexdigest()):
                steps = _asus_ac68u_hints(root, "usr/sbin/httpd")
            self.assertTrue(any(s["kind"] == "mkdir" and
                                s["args"]["path"] == "/var/run" for s in steps))
            self.assertTrue(any(s["kind"] == "write_text" and
                                s["args"]["path"] == "/dev/nvram" for s in steps))
            self.assertTrue(any(s["kind"] == "copy_host_file" and
                                s["args"]["dst"] == "/etc/cert.pem" for s in steps))


if __name__ == "__main__":
    unittest.main()
