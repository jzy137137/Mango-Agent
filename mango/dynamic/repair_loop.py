"""Automated execute -> structured failure -> DeepSeek repair loop."""
from __future__ import annotations

import json
import time
import copy
from pathlib import Path

from mango.dynamic.adapter_composer import SYSTEM_PROMPT
from mango.dynamic.adapter_executor import (
    AdapterExecutor, cleanup_new_sysv_shm, sysv_shm_ids,
)
from mango.dynamic.discovery_agent import validate_adapter
from mango.dynamic.runtime_agent import (
    DirectorySnapshot, extract_json_object,
)


def _briefing_compact(staged: dict) -> dict:
    b = staged.get("briefing", {})
    credential_hints = {}
    for line in b.get("nvram_admin_lines", []):
        if "=" in line:
            key, value = line.split("=", 1)
            if "admin" in key.lower() or "user" in key.lower():
                credential_hints[key.strip()] = value.strip()
    return {
        "dangling_symlinks": b.get("dangling_symlinks", [])[:25],
        "system_defaults_admin_lines": b.get("system_defaults_admin_lines", []),
        "jnap_action_urls": b.get("jnap_action_urls", [])[:20],
        "rc_scripts": b.get("rc_scripts", []),
        "inittab_lines": b.get("inittab_lines", []),
        "startup_candidates": b.get("startup_candidates", []),
        "runtime_profiles": b.get("runtime_profiles", []),
        "binary_http_hints": [
            {"path": h.get("path"), "text": str(h.get("text", ""))[:200]}
            for h in b.get("binary_http_hints", [])[:20]
        ],
        "elf_arch_hints": b.get("elf_arch_hints", []),
        "nvram_admin_lines": b.get("nvram_admin_lines", []),
        "nvram_network_lines": b.get("nvram_network_lines", []),
        "credential_hints": credential_hints,
    }


def build_repair_messages(staged: dict, adapter: dict, result: dict) -> list[dict]:
    """Build compact repair context from evidence + last execution failure."""
    failed = {
        "status": result.get("status"),
        "failed_action": result.get("failed_action"),
        "warnings": result.get("warnings"),
        "acceptance": result.get("acceptance"),
        "tail": result.get("history", [])[-5:],
        "process_tails": result.get("process_tails"),
    }
    system = SYSTEM_PROMPT + (
        "\\nREPAIR MODE: You already produced an adapter; the executor ran it and "
        "returned the failure below. Output a complete corrected adapter JSON. "
        "The adapter MUST include an `acceptance` list of formal checks, e.g. "
        '{"kind":"http_body_contains","text":"index.asp"} or '
        '{"kind":"file_exists","path":"/tmp/..."}. '
        "Keep every allowed step kind rule from above and do not regress working steps."
        " The evaluator's acceptance conditions are FIXED and will overwrite yours;"
        " changing or weakening acceptance cannot succeed. If acceptance failed,"
        " fix the actual behavior. Treat credential_hints as firmware ground "
        "truth; an empty credential value means the password is empty. If "
        "credential_hints['admin_password'] == '', the HTTP form must use "
        "login_pass= and log_pass= (base64 of an empty string is empty) — never "
        "the literal password 'admin'."
    )
    user = {
        "facts": staged.get("facts", {}),
        "briefing": _briefing_compact(staged),
        "previous_adapter": adapter,
        "execution_result": failed,
    }
    return [
        {"role": "system", "content": system},
        {"role": "user", "content": json.dumps(user, ensure_ascii=False)},
    ]


class AutoRepairLoop:
    def __init__(self, rootfs, staged: dict, initial_adapter: dict, chat, *,
                 max_rounds=2, max_tokens=3000, log=None, attempt_fn=None,
                 acceptance=None):
        self.rootfs = Path(rootfs).resolve()
        self.staged = staged
        self.adapter = initial_adapter
        self.chat = chat
        self.max_rounds = max_rounds
        self.max_tokens = max_tokens
        self.log = log or (lambda *a, **k: None)
        self.attempt_fn = attempt_fn
        self.acceptance = acceptance
        self.trace: list[dict] = []

    def _attempt(self, adapter: dict) -> dict:
        if self.attempt_fn is not None:
            return self.attempt_fn(adapter)
        exe = AdapterExecutor(self.rootfs)
        warnings = exe.preflight(adapter)
        if warnings:
            return {"status": "preflight_failed", "warnings": warnings,
                    "history": []}
        snap = DirectorySnapshot(self.rootfs)
        shm_before = sysv_shm_ids()
        snap.create()
        try:
            result = exe.run(adapter)
            result = exe.finalize_acceptance(adapter, result)
        except BaseException:
            exe.terminate_children()
            exe.cleanup_interfaces()
            cleanup_new_sysv_shm(shm_before)
            snap.restore()
            raise
        if result.get("status") not in ("accepted", "executed"):
            exe.terminate_children()
            exe.cleanup_interfaces()
            result["process_tails"] = exe.process_tails()
            result["cleaned_shm"] = cleanup_new_sysv_shm(shm_before)
            snap.restore()
            result["rolled_back"] = True
        elif result.get("status") == "executed":
            # Formal acceptance is required to call an adapter accepted.
            result["status"] = "acceptance_missing"
            exe.terminate_children()
            exe.cleanup_interfaces()
            result["cleaned_shm"] = cleanup_new_sysv_shm(shm_before)
            snap.restore()
            result["rolled_back"] = True
        return result

    def run(self) -> dict:
        started = time.time()
        self.trace = []
        adapter = self.adapter
        for round_no in range(1, self.max_rounds + 1):
            if self.acceptance is not None:
                adapter = dict(adapter)
                adapter["acceptance"] = copy.deepcopy(self.acceptance)
            self.log(f"[repair-loop] attempt {round_no}: {adapter.get('name')}")
            result = self._attempt(adapter)
            self.trace.append({"round": round_no, "adapter": adapter,
                               "result": result})
            if result.get("status") == "accepted":
                return {"status": "accepted", "rounds": round_no,
                        "elapsed_s": round(time.time() - started, 1),
                        "adapter": adapter, "trace": self.trace}
            if round_no >= self.max_rounds:
                break
            try:
                reply = self.chat(
                    None, build_repair_messages(self.staged, adapter, result),
                    max_tokens=self.max_tokens)
                repaired = extract_json_object(reply)
                validate_adapter(repaired)
            except Exception as exc:
                self.trace.append({"round": round_no, "repair_error":
                                   f"{type(exc).__name__}: {exc}"})
                break
            adapter = repaired
        return {"status": "budget_exhausted", "rounds": len(self.trace),
                "elapsed_s": round(time.time() - started, 1),
                "adapter": adapter, "trace": self.trace}
