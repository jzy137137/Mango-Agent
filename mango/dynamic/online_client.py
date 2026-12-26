"""Budgeted online chat client for the hybrid Discovery Agent.

DeepSeek accepts /v1/chat/completions; the bare /chat/completions path can
hang from this Windows host.  urllib/http.client also time out after resolving
IPv6 for this endpoint, so we use curl.exe with --ipv4 and pass the API key
only as an Authorization header (never printed).
"""
from __future__ import annotations

import json
import subprocess
import time


class OnlineBudgetExceeded(RuntimeError):
    pass


class OnlineChatClient:
    def __init__(self, config, *, max_calls=3, max_total_tokens=12000,
                 timeout_seconds=240):
        self.config = config
        self.max_calls = max_calls
        self.max_total_tokens = max_total_tokens
        self.timeout_seconds = timeout_seconds
        self.calls = 0
        self.total_tokens = 0
        self.usages = []
        self.last_truncated_content = ""

    def _endpoint(self, base: str) -> str:
        base = base.rstrip("/")
        return (base if base.endswith("/v1") else base + "/v1") + "/chat/completions"

    def __call__(self, config, messages, *, max_tokens=None):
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
            "temperature": 0,
            "max_tokens": int(max_tokens or 1200),
        }
        cmd = [
            "curl.exe", "-sS", "--ipv4",
            "--max-time", str(self.timeout_seconds),
            "-H", "Authorization: Bearer " + key,
            "-H", "Content-Type: application/json",
            "--data-binary", json.dumps(payload, ensure_ascii=False),
            self._endpoint(base),
        ]
        started = time.time()
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              timeout=self.timeout_seconds + 20)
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
