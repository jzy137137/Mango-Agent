"""Fixed TinyEMU RV64 reference-board observation.

This is the tier-B control path: it boots the upstream Linux/RISC-V image,
observes kernel mount, userspace PID1, and a guest-local HTTP read, and records
an execution receipt.  It is not target-firmware execution and cannot be used
as a recall, precision, or vulnerability result.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = "mango-reference-board/1"
TIER = "tinyemu-rv64-reference"
BOARD = "TinyEMU RV64 (upstream Linux image 2018-09-23)"
EMULATOR_VERSION = "TinyEMU 2019-12-21"
EMULATOR_VERSION_TOKEN = "temu version 2019-12-21,"
FWMAP_KNOWN_EMULATOR_SHA256 = (
    "0834b0af80937c22f7979920ce7f9c12ad7b68c2f419dfcbbcfde17a9eb93146")

ASSET_SHA256 = {
    "bbl64.bin":
        "293610cea7af6c75e4a8337e16c0d62834becbf31ffd9cca35e0c211602349db",
    "kernel-riscv64.bin":
        "293aef345c8e996320de4ca7fc87ff48155a183b3dde00d2f269c8e461b067c5",
    "root-riscv64.bin":
        "04c4e67351934c3b81602698adf56f39961f53fe630f2920ad15bc9c12da971b",
}
REFERENCE_CONFIG = {
    "version": 1,
    "machine": "riscv64",
    "memory_size": 128,
    "bios": "bbl64.bin",
    "kernel": "kernel-riscv64.bin",
    "cmdline": "console=hvc0 root=/dev/vda rw",
    "drive0": {"file": "root-riscv64.bin"},
}
KERNEL_MOUNT = re.compile(
    r"\[\s*\d+\.\d+\] VFS: Mounted root \(ext2 filesystem\) on device 254:0\.")
PROMPT = "~ # "
FINISHED_MARKER = "PROBE_FINISHED"
STAGES = (
    ("kernel", "kernel mounted root filesystem"),
    ("userspace", "userspace PID 1 ready"),
    ("http", "guest-local HTTP read"),
)


def file_sha256(path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def canonical_digest(value) -> str:
    data = json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def validate_assets(assets_dir) -> dict[str, str]:
    root = Path(assets_dir)
    hashes: dict[str, str] = {}
    errors: list[str] = []
    for name, expected in ASSET_SHA256.items():
        path = root / name
        if not path.is_file():
            errors.append(f"missing {name}")
            continue
        actual = file_sha256(path)
        hashes[name] = actual
        if actual != expected:
            errors.append(f"{name}: sha256 mismatch")
    if errors:
        raise ValueError("reference-board assets invalid: " + "; ".join(errors))
    return hashes


def inspect_emulator(temu, *, expected_sha256: str | None = None) -> dict:
    emulator = Path(temu)
    if not emulator.is_file():
        raise ValueError(f"TinyEMU executable not found: {emulator}")
    completed = subprocess.run(
        [str(emulator), "-h"], capture_output=True, timeout=10, check=False)
    text = (completed.stdout + completed.stderr).decode("utf-8", "replace")
    if EMULATOR_VERSION_TOKEN not in text:
        raise ValueError(
            f"need TinyEMU 2019-12-21; got: {text.strip().splitlines()[:1]}")
    sha = file_sha256(emulator)
    if expected_sha256 and sha.lower() != str(expected_sha256).lower():
        raise ValueError(
            f"TinyEMU sha256 mismatch: {sha} != {expected_sha256}")
    return {
        "path": str(emulator.resolve()),
        "version": EMULATOR_VERSION,
        "sha256": sha,
        "version_output": (text.strip().splitlines() or [""])[0][:300],
        "fwmap_known_sha256": FWMAP_KNOWN_EMULATOR_SHA256,
        "matches_fwmap_known_sha256": sha == FWMAP_KNOWN_EMULATOR_SHA256,
    }


def probe_commands(execution_id: str) -> str:
    return (
        "stty -echo\n"
        "printf '\\nPID1=%s\\n' \"$(cat /proc/1/comm)\"\n"
        "busybox ifconfig lo 127.0.0.1 up\n"
        "mkdir -p /tmp/mango-www\n"
        f"echo MANGO-RV64-{execution_id} > /tmp/mango-www/health.txt\n"
        "busybox httpd -p 127.0.0.1:8080 -h /tmp/mango-www && "
        "body=$(busybox wget -q -O - http://127.0.0.1:8080/health.txt) && "
        "printf '\\n%s\\n' \"$body\"\n"
        f"printf '\\n{FINISHED_MARKER}\\n'\n"
    )


def select_lines(serial: str, execution_id: str) -> list[str]:
    """Keep only the three ordered stage lines, as fwmap's reference boot."""
    expected_userspace = "PID1=init"
    expected_http = f"MANGO-RV64-{execution_id}"
    selected: list[str] = []
    for line in str(serial or "").replace("\r", "").splitlines():
        if len(selected) == 0:
            if KERNEL_MOUNT.fullmatch(line):
                selected.append(line)
        elif len(selected) == 1 and line == expected_userspace:
            selected.append(line)
        elif len(selected) == 2 and line == expected_http:
            selected.append(line)
        if len(selected) == 3:
            break
    return selected


def stage_receipts(lines: list[str]) -> list[dict]:
    out = []
    for index, (stage_id, label) in enumerate(STAGES):
        observed = len(lines) > index
        out.append({"id": stage_id, "label": label, "observed": observed,
                    "line": lines[index] if observed else None})
    return out


def observe(emulator, config_path, execution_id: str, *, timeout: float = 60.0,
            output_limit: int = 1 << 20, log=print) -> dict:
    """Boot one TinyEMU config and drive the guest serial console."""
    import select

    started = time.monotonic()
    reason = "timeout"
    output = bytearray()
    sent = False
    process = subprocess.Popen(
        [str(emulator), str(config_path)], stdin=subprocess.PIPE,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        deadline = time.monotonic() + max(0.1, float(timeout))
        while time.monotonic() < deadline:
            ready, _, _ = select.select([process.stdout], [], [], 0.25)
            if not ready:
                if process.poll() is not None:
                    reason = "exited"
                    break
                continue
            block = os.read(process.stdout.fileno(), 8192)
            if not block:
                reason = "exited"
                break
            output.extend(block)
            if len(output) > output_limit:
                reason = "output_limit"
                break
            if not sent and PROMPT.encode("ascii") in output:
                process.stdin.write(
                    probe_commands(execution_id).encode("ascii"))
                process.stdin.flush()
                sent = True
                log(f"[reference-board] probe commands sent after "
                    f"{time.monotonic() - started:.2f}s")
            if (FINISHED_MARKER.encode("ascii") + b"\n") in \
                    output.replace(b"\r", b""):
                reason = "probe_finished"
                break
    finally:
        try:
            process.kill()
        except OSError:
            pass
        try:
            process.wait(timeout=5)
        except Exception:                                  # noqa: BLE001
            pass
        for stream in (process.stdin, process.stdout):
            try:
                stream.close()
            except Exception:                              # noqa: BLE001
                pass
    serial = output.decode("utf-8", "replace")
    return {
        "reason": reason,
        "elapsed_s": round(time.monotonic() - started, 2),
        "lines": select_lines(serial, execution_id),
        "serial": serial,
        "sent": sent,
    }


def run_reference_board(emulator, assets_dir, *,
                        execution_id: str | None = None,
                        timeout: float = 60.0,
                        expected_emulator_sha256: str | None = None,
                        serial_out=None, log=print) -> dict:
    execution = execution_id or uuid.uuid4().hex
    if not re.fullmatch(r"[0-9a-fA-F]{8,64}", str(execution)):
        raise ValueError("execution_id must be 8..64 hexadecimal characters")
    assets = validate_assets(assets_dir)
    emulator_info = inspect_emulator(
        emulator, expected_sha256=expected_emulator_sha256)
    conditions = {
        "tier": TIER,
        "board": BOARD,
        "config": REFERENCE_CONFIG,
        "observation": {
            "prompt": PROMPT,
            "http_url": "http://127.0.0.1:8080/health.txt",
            "finished_marker": FINISHED_MARKER,
            "timeout": float(timeout),
            "output_limit": 1 << 20,
        },
        "emulator": {
            "version": emulator_info["version"],
            "sha256": emulator_info["sha256"],
        },
        "assets": assets,
    }
    digest = canonical_digest(conditions)
    with tempfile.TemporaryDirectory(prefix="mango-rv64-") as tmp:
        root = Path(tmp)
        for name in ASSET_SHA256:
            (root / name).symlink_to(
                (Path(assets_dir) / name).resolve())
        config_path = root / "board.cfg"
        config_path.write_text(json.dumps(REFERENCE_CONFIG), encoding="utf-8")
        observed = observe(
            emulator_info["path"], config_path, execution,
            timeout=timeout, log=log)
    if serial_out:
        Path(serial_out).write_text(observed["serial"], encoding="utf-8")
    lines = observed["lines"]
    stages = stage_receipts(lines)
    if len(lines) == len(STAGES) and observed["reason"] == "probe_finished":
        status = "verified"
    elif lines:
        status = "partial"
    else:
        status = "not_verified"
    receipt = {
        "schema": SCHEMA,
        "kind": "reference-board-observation",
        "tier": TIER,
        "board": BOARD,
        "execution_id": execution,
        "generated_at": datetime.now(timezone.utc).isoformat(
            timespec="seconds"),
        "status": status,
        "stages": stages,
        "selected_lines": lines,
        "reason": observed["reason"],
        "elapsed_s": observed["elapsed_s"],
        "conditions": conditions,
        "conditions_sha256": digest,
        "emulator": emulator_info,
        "assets": assets,
        "config": REFERENCE_CONFIG,
        "probe": {
            "prompt": PROMPT,
            "http_url": "http://127.0.0.1:8080/health.txt",
            "guest_pid1": "PID1=init",
            "marker": f"MANGO-RV64-{execution}",
            "finished_marker": FINISHED_MARKER,
            "commands_sent": bool(observed["sent"]),
        },
        "serial_bytes": len(observed["serial"].encode("utf-8")),
        "serial_sha256": hashlib.sha256(
            observed["serial"].encode("utf-8")).hexdigest(),
        "limitations": [
            "This is a fixed upstream RISC-V reference board, not target firmware.",
            "It is execution-pipeline and observation evidence, not a vulnerability "
            "or recall/precision result.",
            "The guest uses the upstream Linux image and loopback HTTP; it does "
            "not validate a firmware-specific network stack.",
        ],
    }
    return receipt


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--temu", required=True,
                        help="TinyEMU 2019-12-21 executable")
    parser.add_argument("--assets", required=True,
                        help="directory containing bbl64.bin, kernel-riscv64.bin, "
                             "root-riscv64.bin")
    parser.add_argument("--out", required=True, help="receipt JSON path")
    parser.add_argument("--serial-out", help="optional serial log path")
    parser.add_argument("--timeout", type=float, default=60.0)
    parser.add_argument("--execution-id",
                        help="fixed 8..64 hex execution id (default: random)")
    parser.add_argument("--expect-emulator-sha256",
                        help="fail unless the emulator has this sha256")
    args = parser.parse_args(argv)
    try:
        result = run_reference_board(
            args.temu, args.assets, execution_id=args.execution_id,
            timeout=args.timeout,
            expected_emulator_sha256=args.expect_emulator_sha256,
            serial_out=args.serial_out)
    except Exception as exc:                               # noqa: BLE001
        result = {"schema": SCHEMA, "status": "error",
                  "error": f"{type(exc).__name__}: {exc}"}
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n",
                   encoding="utf-8")
    print(json.dumps({
        "schema": result.get("schema"),
        "status": result.get("status"),
        "execution_id": result.get("execution_id"),
        "reason": result.get("reason"),
        "stages": [item.get("observed") for item in result.get("stages") or []],
        "conditions_sha256": result.get("conditions_sha256"),
        "emulator_sha256": (result.get("emulator") or {}).get("sha256"),
        "out": str(out),
    }, ensure_ascii=False, indent=2))
    return 0 if result.get("status") == "verified" else 1


if __name__ == "__main__":
    raise SystemExit(main())
