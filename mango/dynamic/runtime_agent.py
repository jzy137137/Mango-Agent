"""Local-model Runtime Agent MVP for firmware dynamic-environment setup.

The agent is deliberately small and auditable:

    probe() -> local model chooses ONE action from an allow-list -> run -> observe

Actions are supplied by a target adapter (callables).  The model never gets a
shell; it can only choose from names listed in ``actions``.  A target-specific
adapter is responsible for snapshots and destructive-action policy.

The default client speaks the OpenAI-compatible /v1/chat/completions API of the
llama.cpp server configured in ``local-model/config.local.7b.live.json``.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path


class RuntimeAgentError(RuntimeError):
    """Raised when the model/Actor contract is broken."""


class DirectorySnapshot:
    """Simple whole-rootfs snapshot/restore used as the Runtime Agent sandbox."""

    def __init__(self, root, snapshot_path=None):
        self.root = Path(root).resolve()
        self.snapshot_path = (Path(snapshot_path).resolve() if snapshot_path
                              else self.root.parent / (self.root.name + ".snapshot"))
        self.created = False

    @staticmethod
    def _copy_tree(src, dst):
        """Copy a rootfs without reading device nodes.

        shutil.copytree opens char devices (e.g. /dev/console) to copy their
        contents and can block forever on a tty.  cp -a recreates device nodes
        by metadata only.  Keep shutil for Windows/test environments.
        """
        if os.name == "posix" and shutil.which("cp"):
            subprocess.run(["cp", "-a", str(src), str(dst)],
                           check=True, capture_output=True)
        else:
            shutil.copytree(src, dst, symlinks=True)

    def create(self):
        if self.snapshot_path == self.root:
            raise RuntimeAgentError("snapshot path must differ from rootfs")
        if self.snapshot_path.exists():
            shutil.rmtree(self.snapshot_path)
        self._copy_tree(self.root, self.snapshot_path)
        self.created = True
        return {"path": str(self.snapshot_path), "copied": True}

    def restore(self):
        if not self.created:
            raise RuntimeAgentError("restore called before snapshot")
        if self.root == self.snapshot_path:
            raise RuntimeAgentError("refuse to restore snapshot over itself")
        if self.root.exists():
            shutil.rmtree(self.root)
        self._copy_tree(self.snapshot_path, self.root)
        return {"restored": True, "path": str(self.snapshot_path)}


def load_model_config(path) -> dict:
    config = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    if not config.get("llm_base_url") or not config.get("llm_model"):
        raise RuntimeAgentError("llm_base_url and llm_model are required")
    return config


def chat_completion(config: dict, messages: list[dict], *,
                    max_tokens: int | None = None,
                    timeout: float | None = None) -> str:
    """Call an OpenAI-compatible chat completion endpoint (local llama.cpp OK)."""
    base = str(config["llm_base_url"]).rstrip("/")
    payload = {
        "model": config["llm_model"],
        "messages": messages,
        "temperature": 0,
    }
    payload.update(config.get("llm_options") or {})
    if max_tokens is not None:
        payload["max_tokens"] = max_tokens
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "Mango-Agent/1.0",
    }
    key_env = config.get("api_key_env") or ""
    key = os.environ.get(key_env) if key_env else None
    if key:
        headers["Authorization"] = f"Bearer {key}"
    request = urllib.request.Request(
        base + "/chat/completions",
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    proxy = str(config.get("llm_proxy") or "").strip()
    opener = (
        urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
        if proxy else None
    )
    try:
        timeout_value = timeout or config.get("timeout_seconds", 300)
        if opener is not None:
            response_context = opener.open(request, timeout=timeout_value)
        else:
            response_context = urllib.request.urlopen(
                request, timeout=timeout_value)
        with response_context as response:
            reply = json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise RuntimeAgentError(f"local model request failed: {exc}") from exc
    try:
        choice = reply["choices"][0]
        if choice.get("finish_reason") == "length":
            raise RuntimeAgentError("model output was truncated (finish_reason=length)")
        content = choice["message"].get("content") or ""
    except (KeyError, IndexError, TypeError) as exc:
        raise RuntimeAgentError(f"unexpected chat completion response: {exc}") from exc
    if not content.strip():
        raise RuntimeAgentError("model returned empty content")
    return content


def extract_json_object(text: str) -> dict:
    """Parse the first JSON object in model output (tolerant of code fences/prose)."""
    text = (text or "").strip()
    fence = re.search(r"```(?:json)?\s*(.*?)```", text, re.S | re.I)
    if fence:
        text = fence.group(1).strip()
    decoder = json.JSONDecoder()
    for match in re.finditer(r"\{", text):
        try:
            value, _ = decoder.raw_decode(text[match.start():])
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            return value
    raise RuntimeAgentError("model did not return a JSON object")


@dataclass
class RuntimeAction:
    name: str
    description: str
    run: object  # Callable[[], dict]
    destructive: bool = False


class RuntimeAgent:
    """Small probe/act/observe loop with an explicit action allow-list."""

    def __init__(self, config: dict, *, actions: list[RuntimeAction],
                 probe, goal_check=None, max_rounds: int = 8,
                 allow_destructive: bool = False, log=None,
                 chat=None):
        names = [a.name for a in actions]
        if len(names) != len(set(names)):
            raise RuntimeAgentError("action names must be unique")
        self.config = config
        self.actions = {a.name: a for a in actions}
        self.probe = probe
        self.goal_check = goal_check or (lambda state: bool(state.get("done")))
        self.max_rounds = max_rounds
        self.allow_destructive = allow_destructive
        self.log = log or (lambda *a, **k: None)
        self.chat = chat or chat_completion
        self.history: list[dict] = []

    def _prompt(self, state: dict) -> list[dict]:
        action_doc = [
            {"name": a.name, "description": a.description,
             **({"destructive": True} if a.destructive else {})}
            for a in self.actions.values()
            if self.allow_destructive or not a.destructive
        ]
        system = (
            "You are Mango Runtime Agent. Choose exactly one allowed action that "
            "is most likely to advance the runtime setup goal. Never invent an "
            "action. Prefer a small reversible fix followed by re-observation. "
            "Output ONE JSON object only, with fields: "
            '{"action":"<name>","reason":"<short reason>","expect":"<expected observation>"}.'
        )
        user = {
            "goal": "reach dynamic verification readiness",
            "state": state,
            "actions": action_doc,
            "tried_so_far": self.history[-6:],
        }
        return [
            {"role": "system", "content": system},
            {"role": "user", "content": json.dumps(user, ensure_ascii=False)},
        ]

    def choose_action(self, state: dict) -> dict:
        reply = self.chat(
            self.config, self._prompt(state),
            max_tokens=int(self.config.get("runtime_agent_max_tokens", 256)),
        )
        decision = extract_json_object(reply)
        action = decision.get("action")
        if not isinstance(action, str) or action not in self.actions:
            raise RuntimeAgentError(f"model chose unavailable action: {action!r}")
        spec = self.actions[action]
        if spec.destructive and not self.allow_destructive:
            raise RuntimeAgentError(f"destructive action blocked: {action}")
        return {
            "action": action,
            "reason": str(decision.get("reason", ""))[:500],
            "expect": str(decision.get("expect", ""))[:500],
        }

    def run(self, state0: dict | None = None) -> dict:
        self.history = []
        started = time.time()
        state = state0 if state0 is not None else self.probe()
        for round_no in range(1, self.max_rounds + 1):
            if self.goal_check(state):
                return {
                    "status": "done", "rounds": round_no - 1,
                    "elapsed_s": round(time.time() - started, 1),
                    "state": state, "history": self.history,
                }
            try:
                decision = self.choose_action(state)
            except Exception as exc:  # keep an auditable failed attempt
                self.history.append({
                    "round": round_no, "status": "model-error",
                    "error": f"{type(exc).__name__}: {exc}",
                    "state_before": state,
                })
                self.log(f"[runtime-agent] round {round_no} model error: {exc}")
                break
            self.log(f"[runtime-agent] round {round_no}: {decision['action']} — {decision['reason']}")
            try:
                result = self.actions[decision["action"]].run()
            except Exception as exc:
                result = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
            state = self.probe()
            self.history.append({
                "round": round_no, **decision, "result": result,
                "state_after": state,
            })
        return {
            "status": "done" if self.goal_check(state) else "budget_exhausted",
            "rounds": len(self.history),
            "elapsed_s": round(time.time() - started, 1),
            "state": state, "history": self.history,
        }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default="local-model/config.local.7b.live.json",
                        help="local model config JSON")
    parser.add_argument("--state", required=True, help="current probe state JSON")
    parser.add_argument("--actions", required=True,
                        help="JSON list of {name,description,destructive?}")
    args = parser.parse_args(argv)
    config = load_model_config(args.config)
    state = json.loads(Path(args.state).read_text(encoding="utf-8-sig"))
    actions = json.loads(Path(args.actions).read_text(encoding="utf-8-sig"))
    names = {a["name"] for a in actions}
    # Planning smoke: only ask the model which action it would pick.
    agent = RuntimeAgent(
        config,
        actions=[RuntimeAction(a["name"], a.get("description", ""), lambda: {})
                 for a in actions],
        probe=lambda: state,
        goal_check=lambda s: bool(s.get("done")),
    )
    decision = agent.choose_action(state)
    if decision["action"] not in names:
        return 2
    print(json.dumps(decision, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
