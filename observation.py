"""Offline observation pack: build, verify, attach.

This is the transport layer for dynamic observation. It does not execute the
firmware; a VM/host runner may produce the payload files.
"""
from __future__ import annotations

import hashlib
import json
import zipfile
from datetime import datetime, timezone
from pathlib import Path

MANIFEST = "manifest.json"
SCHEMA = "observation-pack/1"


def _sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build(source_dir, output_zip, run_id, bundle_id=None):
    source = Path(source_dir)
    output = Path(output_zip)
    bundle_id = bundle_id or output.stem
    files = []
    for path in sorted(source.rglob("*")):
        if not path.is_file():
            continue
        files.append({"name": path.relative_to(source).as_posix(),
                      "sha256": _sha256(path), "size": path.stat().st_size})
    manifest = {"schema": SCHEMA, "kind": "observation", "run_id": run_id,
                "bundle_id": bundle_id,
                "created": datetime.now(timezone.utc).isoformat(),
                "files": files}
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(MANIFEST, json.dumps(manifest, ensure_ascii=False, indent=2))
        for item in files:
            archive.write(source / item["name"], "payload/" + item["name"])
    return manifest


def verify(pack_path):
    with zipfile.ZipFile(pack_path) as archive:
        manifest = json.loads(archive.read(MANIFEST).decode("utf-8"))
        if manifest.get("schema") != SCHEMA:
            return {"ok": False, "reason": "schema_mismatch", "manifest": manifest}
        for item in manifest.get("files", []):
            try:
                data = archive.read("payload/" + item["name"])
            except KeyError:
                return {"ok": False, "reason": "missing_file", "file": item["name"],
                        "manifest": manifest}
            if hashlib.sha256(data).hexdigest() != item["sha256"]:
                return {"ok": False, "reason": "hash_mismatch", "file": item["name"],
                        "manifest": manifest}
    return {"ok": True, "manifest": manifest}


def attach(pack_path, run_id):
    checked = verify(pack_path)
    if not checked["ok"]:
        return {"status": "rejected", "reason": checked["reason"]}
    if checked["manifest"].get("run_id") != run_id:
        return {"status": "rejected", "reason": "run_id_mismatch"}
    return {"status": "attached", "bundle_id": checked["manifest"].get("bundle_id"),
            "files": len(checked["manifest"].get("files", []))}
