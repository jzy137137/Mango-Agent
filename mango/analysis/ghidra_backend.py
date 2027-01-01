"""Generic Ghidra headless decompiler backend.

IDA remains the primary interactive backend.  This module is used when the
target architecture has no usable IDA Hex-Rays decompiler (for example MIPS in
an IDA installation without the matching Hex-Rays plugin), or when a caller
explicitly asks for Ghidra evidence.  Ghidra is invoked in headless mode and
the output is cached by ELF SHA-256.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SCRIPT_DIR = Path(__file__).resolve().parent / "ghidra_scripts"
ADDRESS_RE = re.compile(r"^[0-9a-fA-F]+$")


class GhidraError(RuntimeError):
    """Ghidra is unavailable or failed to produce decompiler evidence."""


def normalize_address(value):
    text = str(value).strip()
    if text.lower().startswith("0x"):
        text = text[2:]
    if not text or len(text) > 16 or not ADDRESS_RE.fullmatch(text):
        raise ValueError("Address must be a hexadecimal string")
    return text.lower()


def find_ghidra_home(config=None):
    """Locate a Ghidra installation without target-specific knowledge."""
    candidates = []
    config = config or {}
    if config.get("ghidra_home"):
        candidates.append(Path(config["ghidra_home"]))
    if os.environ.get("GHIDRA_HOME"):
        candidates.append(Path(os.environ["GHIDRA_HOME"]))
    try:
        from mango.core.evidence_adapter import GHIDRA_HOME as default_home
        candidates.append(Path(default_home))
    except Exception:
        pass
    candidates.extend([
        ROOT / "offline-bundle" / "fwmap" / "tools" / "ghidra_12.2_PUBLIC",
        ROOT / "tools" / "ghidra_12.2_PUBLIC",
    ])
    seen = set()
    for candidate in candidates:
        try:
            resolved = candidate.expanduser().resolve()
        except OSError:
            continue
        if resolved in seen:
            continue
        seen.add(resolved)
        if (resolved / "support" / "analyzeHeadless.bat").is_file() or \
           (resolved / "support" / "analyzeHeadless").is_file():
            return resolved
    return None


def _sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def parse_output(text):
    """Parse the line-oriented record stream emitted by MangoDecompile.java."""
    records = {}
    header = {}
    current = None
    state = "header"
    code_lines = []
    for raw in text.splitlines():
        line = raw.rstrip("\r")
        if state == "header":
            if line.startswith("TARGET_BEGIN "):
                current = normalize_address(line.split(" ", 1)[1])
                records.setdefault(current, {
                    "address": current, "status": "error", "code": "",
                    "name": "", "entry": "", "error": "",
                })
                code_lines = []
                state = "target"
            elif " " in line:
                key, value = line.split(" ", 1)
                header[key.lower()] = value
        elif line.startswith("CODE_BEGIN"):
            code_lines = []
            state = "code"
        elif line.startswith("STATUS ") and state == "target":
            records[current]["status"] = line.split(" ", 1)[1].strip()
        elif line.startswith("NAME ") and state != "code":
            records[current]["name"] = line.split(" ", 1)[1].strip()
        elif line.startswith("ENTRY ") and state != "code":
            records[current]["entry"] = line.split(" ", 1)[1].strip()
        elif line.startswith("ERROR ") and state != "code":
            records[current]["error"] = line.split(" ", 1)[1].strip()
        elif line.startswith("TARGET_END "):
            state = "header"
            current = None
        elif state == "code":
            if line == "CODE_END":
                records[current]["code"] = "\n".join(code_lines) + "\n"
                state = "target"
            else:
                code_lines.append(raw.rstrip("\r"))
    return {"program": header.get("program", ""),
            "language": header.get("language", ""),
            "open_failed": header.get("open_failed", ""),
            "functions": records}


class GhidraDecompiler:
    """Run Ghidra headless and return decompiled C for requested addresses."""

    def __init__(self, binary, config=None, workspace=None, runner=None):
        self.binary = Path(binary).resolve()
        if not self.binary.is_file():
            raise GhidraError(f"Binary not found: {self.binary}")
        self.config = dict(config or {})
        self.home = find_ghidra_home(self.config)
        if self.home is None:
            raise GhidraError(
                "Ghidra not found (set GHIDRA_HOME or config.ghidra_home)")
        self.sha256 = _sha256(self.binary)
        self.script_dir = SCRIPT_DIR
        cache_root = self.config.get("ghidra_cache_dir") or (ROOT / "runs" / "ghidra-cache")
        self.workspace = Path(workspace) if workspace else Path(cache_root) / self.sha256[:16]
        self.workspace = self.workspace.resolve()
        self.workspace.mkdir(parents=True, exist_ok=True)
        self.cache_path = self.workspace / "decompiled.json"
        self.runner = runner or subprocess.run
        self.timeout = int(self.config.get("ghidra_timeout_seconds", 900))

    def _load_cache(self):
        if not self.cache_path.is_file():
            return {}
        try:
            data = json.loads(self.cache_path.read_text(encoding="utf-8"))
        except Exception:
            return {}
        return data if isinstance(data, dict) else {}

    def _save_cache(self, data):
        self.cache_path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n",
                                   encoding="utf-8")

    def _headless_command(self, output_path, addresses):
        bat = self.home / "support" / "analyzeHeadless.bat"
        shell = self.home / "support" / "analyzeHeadless"
        if os.name == "nt" and bat.is_file():
            executable = ["cmd", "/c", str(bat)]
        elif bat.is_file():
            executable = [str(bat)]
        elif shell.is_file():
            executable = [str(shell)]
        else:
            raise GhidraError(f"analyzeHeadless not found under {self.home}")
        project_dir = self.workspace / "project"
        project_dir.mkdir(parents=True, exist_ok=True)
        return executable + [
            str(project_dir), "mango-ghidra", "-import", str(self.binary),
            "-overwrite", "-analysisTimeoutPerFile", "600",
            "-scriptPath", str(self.script_dir),
            "-postScript", "MangoDecompile.java", str(output_path),
        ] + [normalize_address(address) for address in addresses]

    def decompile(self, addresses, force=False):
        """Return {normalized_address: record} for the requested addresses."""
        if isinstance(addresses, (str, int)):
            addresses = [addresses]
        wanted = []
        for address in addresses:
            value = normalize_address(address)
            if value not in wanted:
                wanted.append(value)
        if not wanted:
            return {}
        cache = {} if force else self._load_cache()
        missing = [a for a in wanted if not (cache.get(a) or {}).get("status") == "ok"]
        if missing:
            output_path = self.workspace / f"decomp-{int(time.time() * 1000)}.txt"
            command = self._headless_command(output_path, missing)
            env = dict(os.environ)
            env["GHIDRA_HOME"] = str(self.home)
            try:
                proc = self.runner(command, capture_output=True, text=True,
                                   encoding="utf-8", errors="replace",
                                   timeout=self.timeout, env=env)
            except subprocess.TimeoutExpired:
                raise GhidraError(f"Ghidra timed out after {self.timeout}s") from None
            if proc.returncode != 0 or not output_path.is_file():
                detail = (proc.stderr or proc.stdout or "Ghidra produced no output")[-1200:]
                raise GhidraError(f"Ghidra failed with code {proc.returncode}: {detail}")
            parsed = parse_output(output_path.read_text(encoding="utf-8", errors="replace"))
            for address, record in parsed["functions"].items():
                cache[address] = record
            self._save_cache(cache)
        return {address: cache.get(address, {
            "address": address, "status": "error", "code": "",
            "name": "", "entry": "", "error": "Ghidra produced no record",
        }) for address in wanted}

    @staticmethod
    def as_ida_pseudocode(address, record):
        """Wrap Ghidra C in the minimal header expected by Study helpers."""
        if not record or record.get("status") != "ok":
            raise GhidraError(
                (record or {}).get("error") or f"Ghidra decompilation failed at {address}")
        value = normalize_address(address)
        return (f"/* line: 0, address: 0x{value} */\n"
                f"/* mango_backend: ghidra */\n"
                f"{record.get('code', '')}")
