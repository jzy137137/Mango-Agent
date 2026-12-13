"""On-demand Ghidra M3 backend.

This runs fwmap's MIT-licensed Ghidra M3 extractor as a local subprocess and
returns chain JSON. It is a reverse-engineering backend, not a pre-generated
label import: the cache is produced by running the extractor on the binary.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path


def ensure_flow(binary, cache_path, fwmap_root, ghidra_home, timeout=3600):
    binary = str(Path(binary).resolve())
    cache = Path(cache_path)
    cache.parent.mkdir(parents=True, exist_ok=True)
    if cache.is_file() and cache.stat().st_size > 0:
        try:
            json.loads(cache.read_text(encoding="utf-8-sig"))
            return cache
        except (OSError, ValueError):
            pass
    env = dict(os.environ)
    env["PYTHONPATH"] = str(Path(fwmap_root).resolve())
    env["FWMAP_GHIDRA"] = str(Path(ghidra_home).resolve())
    command = [sys.executable, "-m", "fwmap", "m3", binary,
               "--flow", "--limit", "400", "-o", str(cache)]
    result = subprocess.run(command, cwd=str(Path(fwmap_root)),
                            env=env, capture_output=True, text=True,
                            timeout=timeout)
    if result.returncode != 0 or not cache.is_file():
        raise RuntimeError(
            "Ghidra M3 failed: " + (result.stderr or result.stdout)[-2000:])
    return cache
