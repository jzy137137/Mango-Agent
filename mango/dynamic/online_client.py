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
                 timeout_seconds=240, ledger_path=None, output_retries=None):
        self.config = config
        self.max_calls = max_calls
        self.max_total_tokens = max_total_tokens
        self.timeout_seconds = timeout_seconds
        configured = config.get("llm_output_retries", 1)
        self.max_output_retries = max(
            0, int(output_retries if output_retries is not None else configured))
        self.max_output_tokens = max(
            256, int(config.get("llm_max_output_tokens") or 8192))
        self.calls = 0
        self.total_tokens = 0
        self.usages = []
        self.attempts = []
        self.last_truncated_content = ""
        self.last_finish_reason = None
        self.last_outcome = None
        self.last_error = ""
        self.last_prompt_tokens = 0
        self.ledger_path = Path(ledger_path) if ledger_path else None
        if self.ledger_path and self.ledger_path.exists():
            try:
                saved = json.loads(self.ledger_path.read_text(encoding="utf-8"))
                self.calls = int(saved.get("calls", 0))
                self.total_tokens = int(saved.get("total_tokens", 0))
                self.usages = list(saved.get("usages", []))
                self.attempts = list(saved.get("attempts", []))
                self.last_finish_reason = saved.get("last_finish_reason")
                self.last_outcome = saved.get("last_outcome")
                self.last_error = str(saved.get("last_error") or "")
                self.last_prompt_tokens = int(saved.get("last_prompt_tokens") or 0)
            except Exception:
                pass

    def _save_ledger(self):
        if not self.ledger_path:
            return
        self.ledger_path.parent.mkdir(parents=True, exist_ok=True)
        self.ledger_path.write_text(json.dumps(
            {"calls": self.calls, "total_tokens": self.total_tokens,
             "usages": self.usages, "attempts": self.attempts,
             "max_calls": self.max_calls,
             "max_total_tokens": self.max_total_tokens,
             "max_output_retries": self.max_output_retries,
             "last_finish_reason": self.last_finish_reason,
             "last_outcome": self.last_outcome,
             "last_error": self.last_error,
             "last_prompt_tokens": self.last_prompt_tokens},
            ensure_ascii=False, indent=2),
            encoding="utf-8")

    def _endpoint(self, base: str) -> str:
        base = base.rstrip("/")
        return (base if base.endswith("/v1") else base + "/v1") + "/chat/completions"

    def __call__(self, config, messages, *, max_tokens=None, temperature=None):
        from agent import model_settings
        base, model, key = model_settings(self.config)
        requested_max = int(max_tokens or 1200)
        current_max = requested_max
        last_error = ""
        extra_options = self.config.get("llm_options") or {}
        for attempt_index in range(self.max_output_retries + 1):
            if self.calls >= self.max_calls:
                raise OnlineBudgetExceeded(
                    f"max_calls={self.max_calls} reached"
                    + (f" after retryable output failure: {last_error}"
                       if last_error else ""))
            remaining = self.max_total_tokens - self.total_tokens
            if remaining <= 0:
                raise OnlineBudgetExceeded(
                    f"max_total_tokens={self.max_total_tokens} reached"
                    + (f" after retryable output failure: {last_error}"
                       if last_error else ""))
            prompt_bytes = len(json.dumps(
                messages, ensure_ascii=False).encode("utf-8")) + len(json.dumps(
                    extra_options, ensure_ascii=False).encode("utf-8"))
            prompt_estimate = max(1, prompt_bytes // 3, self.last_prompt_tokens)
            if remaining <= prompt_estimate:
                raise OnlineBudgetExceeded(
                    f"max_total_tokens={self.max_total_tokens} cannot fit "
                    f"estimated prompt tokens={prompt_estimate} "
                    f"(remaining={remaining})")
            effective_max = max(1, min(current_max, remaining - prompt_estimate))
            payload = {
                "model": model,
                "messages": messages,
                "temperature": 0 if temperature is None else temperature,
            }
            payload.update(extra_options)
            payload["max_tokens"] = effective_max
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
            attempt = {
                "attempt": attempt_index + 1,
                "call": self.calls + 1,
                "max_tokens_requested": current_max,
                "max_tokens_used": effective_max,
                "prompt_tokens_estimate": prompt_estimate,
            }
            try:
                try:
                    proc = subprocess.run(cmd, capture_output=True, text=True,
                                          timeout=self.timeout_seconds + 20)
                finally:
                    try:
                        Path(payload_file).unlink()
                    except OSError:
                        pass
                if proc.returncode != 0:
                    last_error = (
                        f"online curl rc={proc.returncode}: {proc.stderr[:300]}")
                    attempt.update({"outcome": "transport_error",
                                    "error": last_error})
                    self.last_outcome = "transport_error"
                    self.last_error = last_error
                    self.attempts.append(attempt)
                    self._save_ledger()
                    if attempt_index < self.max_output_retries:
                        continue
                    raise RuntimeError(last_error)
                try:
                    reply = json.loads(proc.stdout)
                except json.JSONDecodeError as exc:
                    last_error = f"online response not JSON: {proc.stdout[:300]}"
                    attempt.update({"outcome": "transport_error",
                                    "error": last_error})
                    self.last_outcome = "transport_error"
                    self.last_error = last_error
                    self.attempts.append(attempt)
                    self._save_ledger()
                    if attempt_index < self.max_output_retries:
                        continue
                    raise RuntimeError(last_error) from exc
                choice = (reply.get("choices") or [{}])[0]
                usage = reply.get("usage") or {}
                finish_reason = choice.get("finish_reason")
                content = (choice.get("message") or {}).get("content") or ""
                self.calls += 1
                self.total_tokens += int(usage.get("total_tokens") or 0)
                self.last_prompt_tokens = int(usage.get("prompt_tokens") or 0)
                self.last_finish_reason = finish_reason
                usage_entry = {
                    "round": self.calls,
                    "elapsed_s": round(time.time() - started, 1),
                    "finish_reason": finish_reason,
                    **usage,
                }
                if finish_reason == "length":
                    outcome = "truncated"
                    self.last_truncated_content = content
                    last_error = (
                        "online output truncated (finish_reason=length, "
                        f"total_tokens={usage.get('total_tokens', 0)})")
                elif not content.strip():
                    outcome = "empty"
                    last_error = "online model returned empty content"
                else:
                    outcome = "ok"
                usage_entry["outcome"] = outcome
                self.usages.append(usage_entry)
                attempt.update({
                    "outcome": outcome,
                    "finish_reason": finish_reason,
                    **usage,
                    **({"error": last_error} if outcome != "ok" else {}),
                })
                self.attempts.append(attempt)
                self.last_outcome = outcome
                self.last_error = "" if outcome == "ok" else last_error
                self._save_ledger()
                if outcome == "ok":
                    return content
                retryable = outcome in ("truncated", "empty")
                if retryable and attempt_index < self.max_output_retries:
                    if outcome == "truncated":
                        current_max = min(
                            self.max_output_tokens,
                            effective_max * 2)
                    else:
                        current_max = min(
                            self.max_output_tokens, max(effective_max, 256))
                    continue
                raise RuntimeError(last_error)
            except Exception:
                raise

    def usage_summary(self) -> dict:
        return {"calls": self.calls, "total_tokens": self.total_tokens,
                "usages": self.usages, "attempts": self.attempts,
                "max_calls": self.max_calls,
                "max_total_tokens": self.max_total_tokens,
                "max_output_retries": self.max_output_retries,
                "last_finish_reason": self.last_finish_reason,
                "last_outcome": self.last_outcome,
                "last_error": self.last_error,
                "last_prompt_tokens": self.last_prompt_tokens}
