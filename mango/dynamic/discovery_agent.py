"""General Discovery Agent MVP.

Unlike the LN1400 RuntimeAgent, this layer gets no target-specific action
table.  It is given an unpacked rootfs and a small set of read-only tools, then
asks a local model to explore the firmware and propose an adapter:

    list_dir / stat_path / read_text / find_files / search_text
    -> emit_adapter {name, goal, probe: [...], actions: [...]}

The emitted adapter is a proposal for the next stage (a target-specific
RuntimeAgent); this module does not execute its proposed actions.
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import time
from pathlib import Path

from mango.dynamic.runtime_agent import (
    RuntimeAgentError, chat_completion, extract_json_object,
)


class DiscoveryWorkspace:
    """Read-only, rootfs-confined file tools handed to the local model."""

    TOOL_NAMES = ("list_dir", "stat_path", "read_text", "find_files",
                  "search_text", "emit_adapter")

    def __init__(self, rootfs, max_text=8000, max_entries=200):
        self.root = Path(rootfs).resolve()
        self.max_text = max_text
        self.max_entries = max_entries

    def _path(self, rel: str) -> Path:
        if not isinstance(rel, str) or not rel:
            raise RuntimeAgentError("path must be a non-empty relative path")
        p = Path(rel)
        if p.is_absolute():
            raise RuntimeAgentError("absolute paths are not allowed")
        candidate = self.root / p
        resolved = candidate.resolve(strict=False)
        if resolved != self.root and self.root not in resolved.parents:
            raise RuntimeAgentError("path escapes rootfs")
        return candidate

    def _entry(self, path: Path, rel: str) -> dict:
        try:
            st = os.lstat(path)
        except OSError:
            return {"path": rel, "exists": False}
        out = {"path": rel, "exists": True,
               "is_dir": path.is_dir(), "is_file": path.is_file(),
               "is_symlink": path.is_symlink(), "size": st.st_size}
        if path.is_symlink():
            try:
                out["target"] = os.readlink(path)
            except OSError:
                pass
        return out

    def list_dir(self, rel: str = ".", limit: int | None = None) -> dict:
        path = self._path(rel)
        if not path.is_dir():
            return {"error": "not a directory", "path": rel}
        limit = min(int(limit or self.max_entries), self.max_entries)
        entries = []
        try:
            children = sorted(path.iterdir(), key=lambda p: p.name)[:limit]
        except OSError as exc:
            return {"error": str(exc), "path": rel}
        for child in children:
            relchild = child.relative_to(self.root).as_posix()
            entries.append(self._entry(child, relchild))
        return {"path": rel, "truncated": len(children) >= limit,
                "entries": entries}

    def stat_path(self, rel: str) -> dict:
        return self._entry(self._path(rel), rel)

    def read_text(self, rel: str, offset: int = 0, limit: int | None = None) -> dict:
        path = self._path(rel)
        if not path.is_file():
            return {"error": "not a regular file", "path": rel}
        limit = min(int(limit or self.max_text), self.max_text)
        try:
            data = path.read_bytes()[int(offset):int(offset) + limit]
            text = data.decode("utf-8", errors="replace")
            return {"path": rel, "offset": int(offset), "text": text,
                    "truncated": len(data) >= limit}
        except OSError as exc:
            return {"error": str(exc), "path": rel}

    def find_files(self, pattern: str, limit: int = 80) -> dict:
        limit = max(1, min(int(limit), 300))
        raw = str(pattern)
        if "/" not in raw:
            raw = "**/" + raw
        matches = []
        for p in self.root.glob(raw):
            if p.is_file() or p.is_symlink():
                matches.append(p.relative_to(self.root).as_posix())
                if len(matches) >= limit:
                    break
        return {"pattern": pattern, "truncated": len(matches) >= limit,
                "files": matches}

    def search_text(self, pattern: str, glob: str = "**/*.lua",
                    limit: int = 30, ignore_case: bool = True) -> dict:
        try:
            rx = re.compile(pattern, re.I if ignore_case else 0)
        except re.error as exc:
            return {"error": f"bad regex: {exc}"}
        limit = max(1, min(int(limit), 80))
        matches = []
        for p in self.root.glob(glob):
            if not p.is_file():
                continue
            try:
                if p.stat().st_size > 2_000_000:
                    continue
                lines = p.read_text(encoding="utf-8", errors="ignore").splitlines()
            except OSError:
                continue
            for no, line in enumerate(lines, 1):
                if rx.search(line):
                    matches.append({"path": p.relative_to(self.root).as_posix(),
                                    "line": no, "text": line[:400]})
                    if len(matches) >= limit:
                        return {"pattern": pattern, "glob": glob,
                                "truncated": True, "matches": matches}
        return {"pattern": pattern, "glob": glob, "truncated": False,
                "matches": matches}

    def execute(self, tool: str, args: dict):
        if tool not in self.TOOL_NAMES:
            raise RuntimeAgentError(f"unknown or non-readonly tool: {tool}")
        if tool == "emit_adapter":
            return {"ok": True}
        if not isinstance(args, dict):
            raise RuntimeAgentError("tool args must be an object")
        fn = getattr(self, tool)
        allowed = {
            "list_dir": {"rel", "limit"},
            "stat_path": {"rel"},
            "read_text": {"rel", "offset", "limit"},
            "find_files": {"pattern", "limit"},
            "search_text": {"pattern", "glob", "limit", "ignore_case"},
        }[tool]
        return fn(**{k: v for k, v in args.items() if k in allowed})


def validate_adapter(adapter: dict) -> dict:
    if not isinstance(adapter, dict):
        raise RuntimeAgentError("adapter must be an object")
    if not isinstance(adapter.get("name"), str) or not adapter["name"].strip():
        raise RuntimeAgentError("adapter.name is required")
    if not isinstance(adapter.get("goal"), str) or not adapter["goal"].strip():
        raise RuntimeAgentError("adapter.goal is required")
    probe = adapter.get("probe")
    actions = adapter.get("actions")
    if not isinstance(probe, list) or not probe:
        raise RuntimeAgentError("adapter.probe must be a non-empty list")
    if not isinstance(actions, list) or not actions:
        raise RuntimeAgentError("adapter.actions must be a non-empty list")
    names = []
    for action in actions:
        if not isinstance(action, dict) or not isinstance(action.get("name"), str):
            raise RuntimeAgentError("every action needs a name")
        names.append(action["name"])
    if len(names) != len(set(names)):
        raise RuntimeAgentError("action names must be unique")
    return {"name": adapter["name"], "goal": adapter["goal"],
            "probe": probe, "actions": actions,
            "other": {k: v for k, v in adapter.items()
                      if k not in {"name", "goal", "probe", "actions"}}}


class DiscoveryAgent:
    def __init__(self, config, workspace: DiscoveryWorkspace, *,
                 goal: str = "propose a bootstrap/auth adapter for this firmware",
                 max_rounds: int = 14, log=None, chat=None):
        self.config = config
        self.workspace = workspace
        self.goal = goal
        self.max_rounds = max_rounds
        self.log = log or (lambda *a, **k: None)
        self.chat = chat or chat_completion
        self.trace: list[dict] = []

    def _messages(self) -> list[dict]:
        system = (
            "You are Mango Discovery Agent. You have NO target-specific action "
            "table. Inspect the unpacked firmware with only these read-only "
            "tools: list_dir{rel,limit}, stat_path{rel}, read_text{rel,offset,limit}, "
            "find_files{pattern,limit}, search_text{pattern,glob,limit,ignore_case}. "
            "Reply with exactly ONE JSON object: "
            '{"tool":"<name>","args":{...},"reason":"..."} to continue, or '
            '{"tool":"emit_adapter","args":{"adapter":{...}},"reason":"..."} when '
            "you have enough evidence. An adapter must be "
            '{"name":"...","goal":"...","probe":[{"name":"...","kind":"...","args":{...}}],'
            '"actions":[{"name":"...","description":"...","preconditions":"...",'
            '"effect":"...","steps":[{"kind":"...","args":{...}}]}]}. '
            "First inspect likely boot/config/auth/routing files, then emit a "
            "concrete but conservative adapter. Do not invent paths you did not see."
        )
        tail = []
        for item in self.trace[-5:]:
            tail.append({"tool": item["tool"], "args": item["args"],
                         "result": item.get("result")})
        return [
            {"role": "system", "content": system},
            {"role": "user", "content": json.dumps({
                "goal": self.goal,
                "root": str(self.workspace.root),
                "top_level": self.workspace.list_dir("."),
                "recent_trace": tail,
                "next_round": len(self.trace) + 1,
            }, ensure_ascii=False)},
        ]

    def run(self) -> dict:
        self.trace = []
        started = time.time()
        for round_no in range(1, self.max_rounds + 1):
            try:
                reply = self.chat(
                    self.config, self._messages(),
                    max_tokens=int(self.config.get("discovery_agent_max_tokens", 500)),
                )
                decision = extract_json_object(reply)
            except Exception as exc:
                self.trace.append({"round": round_no, "status": "model-error",
                                   "error": f"{type(exc).__name__}: {exc}"})
                break
            tool = decision.get("tool")
            args = decision.get("args") or {}
            reason = str(decision.get("reason", ""))[:500]
            if tool == "emit_adapter":
                adapter = args.get("adapter") if isinstance(args, dict) else None
                try:
                    adapter = validate_adapter(adapter)
                except RuntimeAgentError as exc:
                    self.trace.append({"round": round_no, "tool": tool,
                                       "args": args, "reason": reason,
                                       "error": str(exc)})
                    continue
                self.trace.append({"round": round_no, "tool": tool,
                                   "args": args, "reason": reason,
                                   "result": {"valid": True}})
                return {"status": "adapter_proposed", "rounds": round_no,
                        "elapsed_s": round(time.time() - started, 1),
                        "adapter": adapter, "trace": self.trace}
            if tool not in self.workspace.TOOL_NAMES:
                self.trace.append({"round": round_no, "tool": tool, "args": args,
                                   "reason": reason, "error": "unknown tool"})
                continue
            try:
                result = self.workspace.execute(tool, args)
            except Exception as exc:
                result = {"error": f"{type(exc).__name__}: {exc}"}
            self.log(f"[discovery-agent] round {round_no}: {tool} {json.dumps(args, ensure_ascii=False)[:300]}")
            self.trace.append({"round": round_no, "tool": tool, "args": args,
                               "reason": reason, "result": result})
        return {"status": "budget_exhausted", "rounds": len(self.trace),
                "elapsed_s": round(time.time() - started, 1),
                "trace": self.trace}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default="local-model/config.local.7b.live.json")
    parser.add_argument("--rootfs", required=True)
    parser.add_argument("--max-rounds", type=int, default=14)
    parser.add_argument("--result", default="")
    args = parser.parse_args(argv)
    config = json.loads(Path(args.config).read_text(encoding="utf-8-sig"))
    agent = DiscoveryAgent(config, DiscoveryWorkspace(args.rootfs),
                           max_rounds=args.max_rounds, log=print)
    result = agent.run()
    text = json.dumps(result, ensure_ascii=False, indent=2)
    if args.result:
        Path(args.result).write_text(text, encoding="utf-8")
    print(text[-2000:])
    return 0 if result["status"] == "adapter_proposed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
