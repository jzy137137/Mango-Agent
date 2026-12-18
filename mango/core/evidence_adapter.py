"""fwmap M2 as a Study tool: cached endpoint mapping for the current binary."""
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

FWMAP_ROOT = Path(r"D:\chatgpt\fwmap\fwmap-main")
GHIDRA_HOME = FWMAP_ROOT / "tools" / "ghidra_12.2_PUBLIC"
CACHE_DIR = Path(__file__).resolve().parents[2] / "runs" / "fwmap-cache"


def _sha(binary):
    digest = hashlib.sha256()
    with open(binary, "rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _address(value):
    try:
        return hex(int(str(value), 16)).lower()
    except (TypeError, ValueError):
        return None


def m2(binary):
    """Run (or reuse) fwmap m2 and return its JSON."""
    binary = Path(binary)
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    cache = CACHE_DIR / f"{_sha(binary)}-m2.json"
    if cache.is_file():
        return json.loads(cache.read_text(encoding="utf-8-sig"))
    env = dict(os.environ)
    env["GHIDRA_HOME"] = str(GHIDRA_HOME)
    command = [sys.executable, "-m", "fwmap", "m2", str(binary), "-o", str(cache)]
    result = subprocess.run(command, cwd=str(FWMAP_ROOT), env=env,
                            capture_output=True, text=True, timeout=900)
    if result.returncode != 0 or not cache.is_file():
        raise RuntimeError((result.stderr or result.stdout or "fwmap m2 failed")[-1200:])
    return json.loads(cache.read_text(encoding="utf-8-sig"))


def mappings(data, handler_address=None):
    wanted = _address(handler_address)
    rows = []
    for endpoint in data.get("endpoints", []):
        address = _address(endpoint.get("handler"))
        if wanted and address != wanted:
            continue
        rows.append({
            "endpoint": endpoint.get("uri", ""),
            "handler": endpoint.get("handler_name", ""),
            "handler_address": address,
            "method": "fwmap-" + str(endpoint.get("strategy", "m2")),
            "mapping_status": "found" if address else "candidate",
            "confidence": endpoint.get("confidence", "low"),
            "access_conditions_status": "unverified",
            "gaps": [] if address else ["fwmap 未解析到 handler"],
        })
    return rows


def summary(data):
    endpoints = data.get("endpoints", [])
    return {
        "strategy": data.get("strategy", "unknown"),
        "endpoints": len(endpoints),
        "handlers": len({e.get("handler") for e in endpoints if e.get("handler")}),
    }


def _run(args, cache, timeout=1200):
    if cache.is_file():
        return json.loads(cache.read_text(encoding="utf-8-sig"))
    env = dict(os.environ)
    env["GHIDRA_HOME"] = str(GHIDRA_HOME)
    command = [sys.executable, "-m", "fwmap"] + args
    result = subprocess.run(command, cwd=str(FWMAP_ROOT), env=env,
                            capture_output=True, text=True, timeout=timeout)
    if result.returncode != 0 or not cache.is_file():
        raise RuntimeError((result.stderr or result.stdout or "fwmap failed")[-1200:])
    return json.loads(cache.read_text(encoding="utf-8-sig"))


def auth(binary):
    """M2.5: endpoint authentication evidence."""
    binary = Path(binary)
    sha = _sha(binary)
    cache = CACHE_DIR / f"{sha}-auth.json"
    m2_cache = CACHE_DIR / f"{sha}-m2.json"
    args = ["auth", str(binary), "-o", str(cache), "--limit", "0"]
    if m2_cache.is_file():
        args[2:2] = ["-i", str(m2_cache)]
    return _run(args, cache)


def m3(binary, limit=40):
    """M3.2: source-to-sink flow (summary + flow)."""
    binary = Path(binary)
    sha = _sha(binary)
    summary_path = CACHE_DIR / f"{sha}-m3.json"
    flow_path = CACHE_DIR / f"{sha}-m3.flow.json"
    args = ["m3", str(binary), "-o", str(summary_path), "--flow", "--limit", str(limit)]
    _run(args, summary_path)
    if not flow_path.is_file():
        raise RuntimeError("fwmap m3 did not produce a flow file")
    return json.loads(flow_path.read_text(encoding="utf-8-sig"))


def auth_status(data, handler_address):
    wanted = _address(handler_address)
    for endpoint in data.get("endpoints", []):
        if _address(endpoint.get("handler")) == wanted:
            return endpoint.get("auth", {})
    return {}


def m3_summary(data):
    chains = data.get("chains", [])
    return {"chains": len(chains), "kept": data.get("summary", {}).get("kept", 0),
            "weak": data.get("summary", {}).get("weak", 0),
            "functions": len({c.get("function") for c in chains})}


def cached_m3(binary):
    """Read an existing M3 flow cache without invoking Ghidra."""
    sha = _sha(Path(binary))
    path = CACHE_DIR / f"{sha}-m3.flow.json"
    if not path.is_file():
        return None
    return json.loads(path.read_text(encoding="utf-8-sig"))


