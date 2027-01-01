"""Ghidra fallback backend checks. No real Ghidra invocation is required."""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import agent
from mango.analysis.ghidra_backend import (
    GhidraDecompiler,
    GhidraError,
    find_ghidra_home,
    parse_output,
)


FAKE_OUTPUT = """MANGO_GHIDRA_VERSION 1
PROGRAM uhttpd
LANGUAGE MIPS:BE:32:default
TARGET_BEGIN 40465c
NAME FUN_0040465c
ENTRY 0040465c
STATUS ok
CODE_BEGIN
undefined4 FUN_0040465c(int a, int b)
{
  return 0;
}
CODE_END
TARGET_END 40465c
TARGET_BEGIN 406ec0
NAME uh_check_gzip_file_exist
ENTRY 00406ec0
STATUS ok
CODE_BEGIN
void f(char *p) { }
CODE_END
TARGET_END 406ec0
"""


def fake_home(root):
    home = Path(root) / "ghidra"
    (home / "support").mkdir(parents=True)
    (home / "support" / "analyzeHeadless.bat").write_text("@echo off\n", encoding="utf-8")
    (home / "support" / "analyzeHeadless").write_text("#!/bin/sh\n", encoding="utf-8")
    return home


class TestGhidraBackend(unittest.TestCase):
    def test_parse_output_extracts_code_and_names(self):
        parsed = parse_output(FAKE_OUTPUT)
        self.assertEqual(parsed["program"], "uhttpd")
        self.assertEqual(parsed["language"], "MIPS:BE:32:default")
        first = parsed["functions"]["40465c"]
        self.assertEqual(first["status"], "ok")
        self.assertEqual(first["name"], "FUN_0040465c")
        self.assertIn("return 0;", first["code"])
        second = parsed["functions"]["406ec0"]
        self.assertEqual(second["name"], "uh_check_gzip_file_exist")

    def test_find_home_prefers_configured_path(self):
        with tempfile.TemporaryDirectory() as folder:
            home = fake_home(folder)
            self.assertEqual(find_ghidra_home({"ghidra_home": str(home)}).resolve(),
                             home.resolve())

    def test_decompile_uses_headless_command_and_caches(self):
        with tempfile.TemporaryDirectory() as folder:
            home = fake_home(folder)
            binary = Path(folder) / "sample.elf"
            binary.write_bytes(b"\x7fELF" + b"0" * 20)
            calls = []

            def runner(command, **kwargs):
                calls.append(command)
                # MangoDecompile.java receives the output path as the first script arg.
                index = command.index("MangoDecompile.java")
                output = Path(command[index + 1])
                output.write_text(FAKE_OUTPUT, encoding="utf-8")
                return subprocess.CompletedProcess(command, 0, "", "")

            backend = GhidraDecompiler(
                binary, {"ghidra_home": str(home)}, workspace=Path(folder) / "work",
                runner=runner)
            result = backend.decompile(["0x40465c", "406ec0"])
            self.assertEqual(set(result), {"40465c", "406ec0"})
            self.assertEqual(result["40465c"]["status"], "ok")
            self.assertEqual(len(calls), 1)
            # The command targets the requested binary and uses the generic script.
            self.assertIn("-import", calls[0])
            self.assertIn(str(binary.resolve()), calls[0])
            self.assertIn("MangoDecompile.java", calls[0])
            self.assertIn("40465c", calls[0])
            # A repeated request is served from the cache.
            backend.decompile(["40465c"])
            self.assertEqual(len(calls), 1)

    def test_as_ida_pseudocode_adds_header_and_rejects_failure(self):
        wrapped = GhidraDecompiler.as_ida_pseudocode(
            "0x40465c", {"status": "ok", "code": "int f(void){return 0;}\n"})
        self.assertTrue(wrapped.startswith("/* line: 0, address: 0x40465c */"))
        self.assertIn("mango_backend: ghidra", wrapped)
        with self.assertRaises(GhidraError):
            GhidraDecompiler.as_ida_pseudocode(
                "0x40465c", {"status": "error", "error": "no function"})

    def test_missing_ghidra_is_explicit(self):
        with tempfile.TemporaryDirectory() as folder:
            binary = Path(folder) / "sample.elf"
            binary.write_bytes(b"\x7fELF")
            with patch("mango.analysis.ghidra_backend.find_ghidra_home", return_value=None):
                with self.assertRaises(GhidraError):
                    GhidraDecompiler(binary, {})


class TestIDAWithGhidra(unittest.TestCase):
    def setUp(self):
        self.config = {"ida_url": "http://127.0.0.1:1/mcp", "timeout_seconds": 1,
                       "ghidra_home": "unused-for-mocked-fallback"}
        self.ida = agent.IDA(self.config)
        self.ida.expected_sha256 = "abc"
        self.metadata = {"sha256": "abc", "path": __file__}

    def test_decompile_falls_back_on_hexrays_unavailable(self):
        calls = []
        def rpc(method, params=None):
            calls.append(method)
            if method == "get_metadata":
                return self.metadata
            if method == "decompile_function":
                raise RuntimeError("{'code': -32000, 'message': 'Hex-Rays decompiler is not available'}")
            raise AssertionError(method)
        self.ida.rpc = rpc
        with patch.object(agent.IDA, "_ghidra_decompile", return_value="/* ghidra */\nint f();"):
            result = self.ida.execute("decompile", {"address": "0x40465c"})
        self.assertEqual(result, "/* ghidra */\nint f();")
        self.assertEqual(calls, ["get_metadata", "decompile_function"])

    def test_explicit_ghidra_tool_and_argument_validation(self):
        self.ida.rpc = lambda method, params=None: self.metadata
        with patch.object(agent.IDA, "_ghidra_decompile", return_value="/* ghidra */"):
            self.assertEqual(self.ida.execute("ghidra_decompile", {"address": "0x40465c"}),
                             "/* ghidra */")
            with self.assertRaises(ValueError):
                self.ida.execute("ghidra_decompile", {"address": "not-an-address"})
            with self.assertRaises(ValueError):
                self.ida.execute("ghidra_decompile", {"address": "0x1", "extra": "x"})

    def test_other_rpc_errors_do_not_trigger_fallback(self):
        def rpc(method, params=None):
            if method == "get_metadata":
                return self.metadata
            raise RuntimeError("connection lost")
        self.ida.rpc = rpc
        with self.assertRaises(RuntimeError) as caught:
            self.ida.execute("decompile", {"address": "0x40465c"})
        self.assertNotIn("Ghidra fallback", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
