"""Persistent failure-signature -> repair-attempt knowledge store.

Small, auditable slice of the FirmCure R.S knowledge-base direction.  It
records only counts/adapter names, never firmware payloads or credentials.
"""
from __future__ import annotations

import json
import time
from pathlib import Path

SCHEMA = "mango-repair-knowledge/1"


class RepairKnowledge:
    def __init__(self, path):
        self.path = Path(path)
        self.data = {"schema": SCHEMA, "signatures": {}}
        if self.path.is_file():
            try:
                loaded = json.loads(self.path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict) and isinstance(loaded.get("signatures"), dict):
                    self.data = loaded
            except Exception:                                  # noqa: BLE001
                pass
        self.data.setdefault("signatures", {})

    def lookup(self, signature: str) -> dict | None:
        return self.data["signatures"].get(signature)

    def _entry(self, signature: str) -> dict:
        return self.data["signatures"].setdefault(signature, {
            "attempts": 0, "successes": 0, "updated": None,
            "last_adapter": None,
        })

    def record_attempt(self, signature: str, adapter_name=None):
        e = self._entry(signature)
        e["attempts"] = int(e.get("attempts") or 0) + 1
        if adapter_name:
            e["last_adapter"] = adapter_name
        e["updated"] = int(time.time())

    def record_success(self, signature: str, adapter_name=None):
        e = self._entry(signature)
        e["successes"] = int(e.get("successes") or 0) + 1
        if adapter_name:
            e["last_adapter"] = adapter_name
        e["updated"] = int(time.time())

    def save(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(self.data, ensure_ascii=False, indent=2),
                             encoding="utf-8")


__all__ = ["SCHEMA", "RepairKnowledge"]
