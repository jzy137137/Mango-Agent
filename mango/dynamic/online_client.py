"""Budgeted online chat client for the hybrid Discovery Agent.

DeepSeek accepts /v1/chat/completions; the bare /chat/completions path can
hang from this Windows host.  urllib/http.client also time out after resolving
IPv6 for this endpoint, so we use curl.exe with --ipv4 and pass the API key
only as an Authorization header (never printed).
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path


class OnlineBudgetExceeded(RuntimeError):
    pass


class OnlineChatClient:
    def __init__(self, config, *, max_calls=3, max_total_tokens=12000,
                 timeout_seconds=240, ledger_path=None):
        self.config = config
        self.max_calls = max_calls
        self.max_total_tokens = max_total_tokens
        self.timeout_seconds = timeout_seconds
        self.calls = 0
        self.total_tokens = 0
        self.usages = []
        self.last_truncated_content = ""
        self.ledger_path = Path(ledger_path) if ledger_path else None
        if self.ledger_path and self.ledger_path.exists():
            try:
                saved = json.loads(self.ledger_path.read_text(encoding="utf-8"))
                self.calls = int(saved.get("calls", 0))
                self.total_tokens = int(saved.get("total_tokens", 0))
                self.usages = list(saved.get("usages", []))
            except Exception:
                pass

    def _save_ledger(self):
        if not self.ledger_path:
            return
        self.ledger_path.parent.mkdir(parents=True, exist_ok=True)
        self.ledger_path.write_text(json.dumps(
            {"calls": self.calls, "total_tokens": self.total_tokens,
             "usages": self.usages}, ensure_ascii=False, indent=2),
            encoding="utf-8")

    def _endpoint(self, base: str) -> str:
        base = base.rstrip("/")
        return (base if base.endswith("/v1") else base + "/v1") + "/chat/completions"

    def __call__(self, config, messages, *, max_tokens=None, temperature=None):
        if self.calls >= self.max_calls:
            raise OnlineBudgetExceeded(f"max_calls={self.max_calls} reached")
        if self.total_tokens >= self.max_total_tokens:
            raise OnlineBudgetExceeded(
                f"max_total_tokens={self.max_total_tokens} reached")
        from agent import model_settings
        base, model, key = model_settings(self.config)
        payload = {
            "model": model,
            "messages": messages,
            "temperature": 0 if temperature is None else temperature,
        }
        payload.update(self.config.get("llm_options") or {})
        payload["max_tokens"] = int(max_tokens or 1200)
        # Windows command lines are capped; long transcripts must go through
        # a temp file rather than a giant --data-binary argument.
        with tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-8", suffix=".json",
                prefix="dsh_online_", delete=False) as fh:
            fh.write(json.dumps(payload, ensure_ascii=False))
            payload_file = fh.name
        curl = (shutil.which("curl.exe") if os.name == "nt"
                else shutil.which("curl"))
        if not curl:
            curl = "curl.exe" if os.name == "nt" else "curl"
        cmd = [
            curl, "-sS", "--ipv4",
            "--max-time", str(self.timeout_seconds),
            "-H", "Authorization: Bearer " + key,
            "-H", "Content-Type: application/json",
            "--data-binary", "@" + payload_file,
            self._endpoint(base),
        ]
        proxy = str(self.config.get("llm_proxy") or "").strip()
        if proxy:
            cmd.extend(["--proxy", proxy])
        started = time.time()
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True,
                                  timeout=self.timeout_seconds + 20)
        finally:
            try:
                Path(payload_file).unlink()
            except OSError:
                pass
        if proc.returncode != 0:
            raise RuntimeError(
                f"online curl rc={proc.returncode}: {proc.stderr[:300]}")
        try:
            reply = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            raise RuntimeError(
                f"online response not JSON: {proc.stdout[:300]}") from exc
        choice = (reply.get("choices") or [{}])[0]
        usage = reply.get("usage") or {}
        self.calls += 1
        self.total_tokens += int(usage.get("total_tokens") or 0)
        self.usages.append({"round": self.calls,
                            "elapsed_s": round(time.time() - started, 1),
                            **usage})
        self._save_ledger()
        if choice.get("finish_reason") == "length":
            self.last_truncated_content = (choice.get("message") or {}).get(
                "content") or ""
            raise RuntimeError(
                "online output truncated (finish_reason=length, "
                f"total_tokens={usage.get('total_tokens', 0)})")
        content = (choice.get("message") or {}).get("content") or ""
        if not content.strip():
            raise RuntimeError("online model returned empty content")
        return content

    def usage_summary(self) -> dict:
        return {"calls": self.calls, "total_tokens": self.total_tokens,
                "usages": self.usages}
