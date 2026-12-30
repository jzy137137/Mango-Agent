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
import copy
import fnmatch
import json
import os
import re
import time
from pathlib import Path

from mango.dynamic.runtime_agent import (
    RuntimeAgentError, chat_completion, extract_json_object,
)
from mango.dynamic.jnap_endpoints import discover_action_urls
from mango.dynamic.runtime_profiles import detect_runtime_profiles


class DiscoveryWorkspace:
    """Read-only, rootfs-confined file tools handed to the local model."""

    TOOL_NAMES = ("list_dir", "stat_path", "read_text", "find_files",
                  "search_text", "search_strings", "emit_adapter")

    def __init__(self, rootfs, max_text=8000, max_entries=200):
        self.root = Path(rootfs).resolve()
        self.max_text = max_text
        self.max_entries = max_entries

    def _path(self, rel: str) -> Path:
        if not isinstance(rel, str) or not rel:
            raise RuntimeAgentError("path must be a non-empty relative path")
        # The model naturally writes chroot-style paths (`/etc`, `/usr/sbin`).
        # Treat a leading slash as rootfs-relative, never as the host root.
        # `..`/symlinks that escape the rootfs are still rejected below.
        text = rel.replace("\\", "/").lstrip("/") or "."
        from mango.dynamic.adapter_executor import resolve_in_rootfs
        try:
            resolved = resolve_in_rootfs(self.root, "/" + text)
        except Exception as exc:                           # noqa: BLE001
            raise RuntimeAgentError("path escapes rootfs") from exc
        if resolved != self.root and self.root not in resolved.parents:
            raise RuntimeAgentError("path escapes rootfs")
        return resolved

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
        raw = str(pattern).replace("\\", "/").lstrip("/")
        matches = []
        # fnmatch's ``*`` can cross directory separators (unlike pathlib.glob),
        # so patterns such as ``*/auth*`` find nested auth-named files.
        for p in self.root.rglob("*"):
            if not (p.is_file() or p.is_symlink()):
                continue
            rel = p.relative_to(self.root).as_posix()
            if fnmatch.fnmatchcase(rel, raw) or fnmatch.fnmatchcase(p.name, raw):
                matches.append(rel)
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

    def search_strings(self, pattern: str, glob: str = "**/*",
                       limit: int = 30, min_len: int = 4,
                       ignore_case: bool = True) -> dict:
        """Search printable runs in binary/text files (like ``strings | grep``)."""
        try:
            rx = re.compile(pattern, re.I if ignore_case else 0)
        except re.error as exc:
            return {"error": f"bad regex: {exc}"}
        limit = max(1, min(int(limit), 80))
        min_len = max(2, min(int(min_len), 32))
        runs = re.compile(rb"[\x20-\x7e]{%d,}" % min_len)
        matches = []
        for p in self.root.glob(glob):
            if not p.is_file():
                continue
            try:
                if p.stat().st_size > 4_000_000:
                    continue
                data = p.read_bytes()
            except OSError:
                continue
            for run in runs.findall(data):
                text = run.decode("ascii", errors="ignore")
                if rx.search(text):
                    matches.append({"path": p.relative_to(self.root).as_posix(),
                                    "text": text[:500]})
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
            "search_strings": {"pattern", "glob", "limit", "min_len",
                               "ignore_case"},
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
    actions = copy.deepcopy(actions)
    for action in actions:
        for step in action.get("steps") or []:
            if step.get("kind") != "http_request":
                continue
            args = dict(step.get("args") or {})
            path = str(args.get("path") or "/")
            if not path.startswith("/"):
                path = "/" + path
            args["path"] = path
            step["args"] = args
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
                 goal: str = ("find how the main admin web/JNAP service starts, "
                              "its admin auth/syscfg setup and required runtime "
                              "directories; propose a bootstrap/auth adapter"),
                 max_rounds: int = 14, log=None, chat=None):
        self.config = config
        self.workspace = workspace
        self.goal = goal
        self.max_rounds = max_rounds
        self.log = log or (lambda *a, **k: None)
        self.chat = chat or chat_completion
        self.trace: list[dict] = []
        self.briefing = build_rootfs_briefing(workspace)

    @staticmethod
    def _brief(result, limit=900) -> str:
        if isinstance(result, dict):
            if "entries" in result and isinstance(result["entries"], list):
                parts = []
                for entry in result["entries"]:
                    mark = "/" if entry.get("is_dir") else ""
                    parts.append(str(entry.get("path", "")) + mark)
                result = {"path": result.get("path"), "entries": parts,
                          "truncated": result.get("truncated")}
            elif "files" in result and isinstance(result["files"], list):
                result = {"pattern": result.get("pattern"),
                          "files": result["files"][:60],
                          "truncated": result.get("truncated")}
            elif "matches" in result and isinstance(result["matches"], list):
                result = {"pattern": result.get("pattern"),
                          "matches": result["matches"][:20]}
        try:
            text = json.dumps(result, ensure_ascii=False)
        except Exception:
            text = str(result)
        return text if len(text) <= limit else text[:limit] + "…"

    @staticmethod
    def _suggestions(last: dict | None) -> list[dict]:
        """Concrete next calls derived from the last successful tool result."""
        if not last:
            return []
        result = last.get("result")
        if not isinstance(result, dict):
            return []
        priority = ("init.d", "system_default", "auth", "login", "passwd",
                    "jnap", "syscfg", "sysevent", "lighttpd", "http", "server",
                    "network", "config")

        def score(path: str) -> int:
            low = str(path).lower()
            return max((i for i, word in enumerate(priority) if word in low),
                       default=len(priority)) + 1

        out = []
        files = result.get("files")
        if isinstance(files, list):
            for p in sorted(files, key=score)[:8]:
                out.append({"tool": "read_text",
                            "args": {"rel": p, "offset": 0, "limit": 2000}})
                out.append({"tool": "list_dir",
                            "args": {"rel": p.rsplit("/", 1)[0] or "."}})
        for match in (result.get("matches") or [])[:5]:
            if isinstance(match, dict) and match.get("path"):
                out.append({"tool": "read_text",
                            "args": {"rel": match["path"], "offset": 0,
                                     "limit": 2000}})
        entries = sorted(result.get("entries") or [],
                         key=lambda e: score(e.get("path", "")))
        for entry in entries[:20]:
            if isinstance(entry, dict) and entry.get("path"):
                if entry.get("is_dir"):
                    out.append({"tool": "list_dir",
                                "args": {"rel": entry["path"], "limit": 20}})
                else:
                    out.append({"tool": "read_text",
                                "args": {"rel": entry["path"], "offset": 0,
                                         "limit": 1000}})
        return out[:12]

    def _messages(self) -> list[dict]:
        system = (
            "You are Mango Discovery Agent. You have NO target-specific action "
            "table. Inspect the unpacked firmware with only these read-only "
            "tools: list_dir{rel,limit}, stat_path{rel}, read_text{rel,offset,limit}, "
            "find_files{pattern,limit}, search_text{pattern,glob,limit,ignore_case}. "
            "Binary-strings search: search_strings{pattern,glob,limit,min_len}; "
            "use glob '**/*' when searching binaries for httpd/startup commands. "
            "Paths may be written root-relative (`etc/system_defaults`) or "
            "chroot-style (`/etc/system_defaults`); both mean inside the rootfs. "
            "Reply with exactly ONE JSON object: "
            '{"tool":"<name>","args":{...},"reason":"..."} to continue, or '
            '{"tool":"emit_adapter","args":{"adapter":{...}},"reason":"..."} when '
            "you have enough evidence. An adapter must be "
            '{"name":"...","goal":"...","probe":[{"name":"...","kind":"...","args":{...}}],'
            '"actions":[{"name":"...","description":"...","preconditions":"...",'
            '"effect":"...","steps":[{"kind":"...","args":{...}}]}]}. '
            "First inspect likely boot/config/auth/routing files, then emit a "
            "concrete but conservative adapter. Do not invent paths you did not see. "
            "If a search returns no files, try a different term/directory or "
            "search_text; do not repeat a call listed in blocked_calls. "
            "Use last_successful_observation to remember files you already found."
            " If recent_trace says duplicate tool call, you MUST NOT repeat it: "
            "choose a call from suggested_next_calls or emit_adapter."
            " Focus on: how the main admin web/JNAP service is started, its "
            "admin auth/syscfg keys or lock/unlock, required runtime dirs/"
            "symlinks, and candidate endpoint/action names. Prefer init.d, "
            "system_defaults, auth/JNAP config and service scripts."
        )
        tail = []
        for item in self.trace[-5:]:
            tail.append({"tool": item["tool"], "args": item["args"],
                         "result_brief": self._brief(item.get("result"))})
        blocked = []
        last_success = None
        for item in self.trace:
            result = item.get("result")
            if (isinstance(result, dict)
                    and "duplicate tool call" in str(result.get("error", ""))):
                sig = json.dumps([item.get("tool"), item.get("args")],
                                 sort_keys=True, ensure_ascii=False)
                if sig not in blocked:
                    blocked.append(sig)
        last_success_item = None
        for item in reversed(self.trace):
            result = item.get("result")
            if isinstance(result, dict) and not result.get("error"):
                last_success_item = item
                last_success = {"tool": item.get("tool"), "args": item.get("args"),
                                "result_brief": self._brief(result)}
                break
        tried = {
            json.dumps([item.get("tool"), item.get("args")],
                       sort_keys=True, ensure_ascii=False)
            for item in self.trace
        }
        suggestions = []
        for item in reversed(self.trace):
            result = item.get("result")
            if not isinstance(result, dict) or result.get("error"):
                continue
            candidates = [
                s for s in self._suggestions(item)
                if json.dumps([s["tool"], s["args"]],
                              sort_keys=True, ensure_ascii=False) not in tried
            ]
            if candidates:
                suggestions = candidates
                break
        top = self.workspace.list_dir(".", limit=80)
        top_names = [e.get("path") for e in top.get("entries", [])]
        return [
            {"role": "system", "content": system},
            {"role": "user", "content": json.dumps({
                "goal": self.goal,
                "root": str(self.workspace.root),
                "top_level": top_names,
                "briefing": self.briefing,
                "recent_trace": tail,
                "blocked_calls": blocked,
                "last_successful_observation": last_success,
                "suggested_next_calls": suggestions,
                "next_round": len(self.trace) + 1,
                "remaining_rounds": self.max_rounds - len(self.trace),
            }, ensure_ascii=False)},
        ]

    def run(self) -> dict:
        self.trace = []
        seen = set()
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
            signature = tool + ":" + json.dumps(args, sort_keys=True,
                                                ensure_ascii=False)
            if signature in seen:
                self.trace.append({
                    "round": round_no, "tool": tool, "args": args,
                    "reason": reason,
                    "result": {"error": "duplicate tool call already tried; "
                                        "choose a different tool, args, or emit_adapter"},
                })
                continue
            seen.add(signature)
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


_SERVICE_NAME_TERMS = ("httpd", "http", "lighttpd", "nginx", "uhttpd",
                       "goahead", "http_server", "web_server", "webs", "web")


def score_startup_candidate(rel: str, text: str = "") -> tuple[int, list[str]]:
    """Name + content score for an init/rc/startup script candidate."""
    name = Path(rel).name.lower()
    reasons: list[str] = []
    score = 0
    for term in _SERVICE_NAME_TERMS:
        if term in name:
            score += 10
            reasons.append(f"name:{term}")
            break
    if name in ("rcs", "rc.sh") or name.startswith("rcs."):
        score += 3
        reasons.append("main-init-name")
    code = "\n".join(
        ln.lower() for ln in text.splitlines()
        if ln.strip() and not ln.lstrip().startswith("#"))
    if code:
        for term, points in (("httpd", 6), ("lighttpd", 6), ("nginx", 6),
                             ("uhttpd", 5), ("goahead", 5), ("web_server", 4),
                             ("http_server", 4), ("webs", 3), ("server", 1),
                             ("web", 1), ("http", 1)):
            if term in code:
                score += points
                reasons.append(f"content:{term}")
    return score, reasons


def extract_network_host_hints(root, files=None):
    """Extract LAN host candidates from default/config files (no firmware names)."""
    import ipaddress
    import re
    root = Path(root)
    hints = []
    seen = set()
    paths = files if files is not None else root.rglob("*")
    for p in paths:
        try:
            if not p.is_file() or p.stat().st_size > 2_000_000:
                continue
            name = p.name.lower()
            if not (p.suffix.lower() in (".cfg", ".conf", ".ini") or
                    "default" in name or "config" in name):
                continue
            text = p.read_text(encoding="utf-8", errors="ignore")
        except (OSError, ValueError):
            continue
        for lineno, line in enumerate(text.splitlines(), 1):
            if "=" not in line:
                continue
            key, value = line.split("=", 1)
            low = key.strip().lower()
            if "lan" not in low or "ip" not in low:
                continue
            match = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", value)
            if not match:
                continue
            ip = match.group(0)
            try:
                addr = ipaddress.ip_address(ip)
                if addr.is_unspecified or addr.is_loopback or addr.is_multicast:
                    continue
            except ValueError:
                continue
            if ip in seen:
                continue
            seen.add(ip)
            hints.append({"host": ip,
                          "source": p.relative_to(root).as_posix(),
                          "key": low, "line": lineno})
            if len(hints) >= 20:
                return hints
    return hints


_FORM_BLOCK_RE = re.compile(r'<form\b([^>]*)>(.*?)</form>', re.I | re.S)
_FORM_ATTR_RE = re.compile(
    r'''([A-Za-z_:][-\w:.]*)\s*=\s*["']([^"']*)["']''')
_FORM_INPUT_RE = re.compile(
    r'<(?:input|select|textarea|button)\b[^>]*>', re.I)
_ENCODE_ASSIGN_RE = re.compile(
    r'''(?:get_by_id|getElementById)\(\s*["']([\w\-]+)["']\s*\)'''
    r'''\s*\.value\s*=\s*([\w.]*(?:base64|btoa|encode64)[\w.]*)\s*\(''',
    re.I)


def extract_login_form_hints(root, candidates=None, *, max_pages=5):
    """Extract login form fields and page-JS encoding evidence deterministically."""
    root = Path(root)
    if candidates is None:
        candidates = [p.relative_to(root).as_posix() for p in root.rglob("*")
                      if p.is_file() and p.name.lower().startswith("login")
                      and p.suffix.lower() in (".asp", ".html", ".htm", ".php",
                                               ".cgi", ".js")]
    hints = []
    for value in candidates or []:
        rel = str(value).replace("\\", "/").lstrip("/")
        path = root / rel
        if not path.is_file():
            continue
        try:
            text = path.read_bytes()[:262144].decode("utf-8", "ignore")
        except OSError:
            continue
        forms = []
        all_names = set()
        for match in _FORM_BLOCK_RE.finditer(text):
            attrs = {k.lower(): v for k, v in _FORM_ATTR_RE.findall(
                match.group(1))}
            action = attrs.get("action")
            if not action:
                continue
            fields = []
            seen = set()
            for tag in _FORM_INPUT_RE.findall(match.group(2)):
                tag_attrs = {k.lower(): v for k, v in _FORM_ATTR_RE.findall(tag)}
                name = tag_attrs.get("name") or tag_attrs.get("id")
                if not name or name in seen:
                    continue
                seen.add(name)
                all_names.add(name)
                fields.append({"name": name,
                               "type": (tag_attrs.get("type") or "text").lower()})
            forms.append({
                "action": action,
                "method": (attrs.get("method") or "get").upper(),
                "fields": fields[:40],
                "hidden_fields": [f["name"] for f in fields
                                  if f["type"] == "hidden"][:20],
            })
        if not forms:
            continue
        base64_fields = sorted({
            match.group(1) for match in _ENCODE_ASSIGN_RE.finditer(text)
            if match.group(1) in all_names
        })
        evidence = []
        for line in text.splitlines():
            low = line.lower()
            if not any(name.lower() in low for name in all_names):
                continue
            if not any(token in low for token in
                       ("base64", "btoa", "encode64")):
                continue
            clean = line.strip()[:260]
            if clean and clean not in evidence:
                evidence.append(clean)
                if len(evidence) >= 12:
                    break
        hints.append({
            "path": rel,
            "forms": forms[:6],
            "base64_fields": base64_fields,
            "encoding_evidence": evidence,
            "note": "static form/JS clues; hidden values may be rendered by the device",
        })
        if len(hints) >= max_pages:
            break
    return hints


def build_rootfs_briefing(workspace: DiscoveryWorkspace) -> dict:
    """Generic heuristic index (no target-specific names) to seed the model."""
    root = workspace.root
    priority = ("init.d", "system_default", "auth", "login", "passwd",
                "jnap", "syscfg", "sysevent", "lighttpd", "nginx", "uhttpd",
                "http", "server", "network", "config", "nvram")
    all_files = [p for p in root.rglob("*")
                 if p.is_file() or p.is_symlink()]
    keyword_files = []
    for p in all_files:
        rel = p.relative_to(root).as_posix()
        if any(word in rel.lower() for word in priority):
            keyword_files.append({"path": rel, "is_symlink": p.is_symlink(),
                                  "size": p.lstat().st_size})
    init_dir = root / "etc/init.d"
    init_scripts = []
    init_dirs = []
    if init_dir.is_dir():
        init_scripts = sorted(p.name for p in init_dir.iterdir()
                              if p.is_file() or p.is_symlink())[:100]
        init_dirs = sorted(p.name for p in init_dir.iterdir()
                           if p.is_dir())[:50]
    alternate_init_scripts = []
    alternate_rc_scripts = []
    for alt_base in ("etc_ro", "etc.tmp", "rom/etc"):
        alt_init_dir = root / alt_base / "init.d"
        if alt_init_dir.is_dir():
            alternate_init_scripts.extend(
                p.relative_to(root).as_posix() for p in alt_init_dir.iterdir()
                if p.is_file() or p.is_symlink())
        alt_rc_dir = root / alt_base / "rc.d"
        if alt_rc_dir.is_dir():
            alternate_rc_scripts.extend(
                p.relative_to(root).as_posix() for p in alt_rc_dir.iterdir()
                if p.is_file() or p.is_symlink())
    alt_sorted = sorted(set(alternate_init_scripts))
    alternate_init_scripts = alt_sorted[:200]
    alternate_rc_scripts = sorted(set(alternate_rc_scripts))[:200]
    etc_ro_init_scripts = [p for p in alternate_init_scripts
                           if p.startswith("etc_ro/init.d/")]
    rc_dir = root / "etc/rc.d"
    rc_scripts = []
    if rc_dir.is_dir():
        rc_scripts = sorted(p.relative_to(root).as_posix()
                            for p in rc_dir.iterdir()
                            if p.is_file() or p.is_symlink())[:80]
    inittab_lines = []
    inittab = root / "etc/inittab"
    if inittab.is_file():
        try:
            inittab_lines = [x.strip()[:300] for x in
                             inittab.read_text(encoding="utf-8", errors="ignore")
                             .splitlines() if x.strip()][:40]
        except OSError:
            pass
    inittab_sysinit_paths = []
    for line in inittab_lines:
        # `::sysinit:/etc/rc.sh` and `:::sysinit:/etc/rc.sh` both occur in
        # vendor inittabs; the action is the second-to-last colon field.
        parts = line.split(":")
        if len(parts) < 4 or parts[-2].strip() != "sysinit":
            continue
        process = parts[-1].strip()
        if process:
            rel = process.split()[0].lstrip("/")
            if rel and rel not in inittab_sysinit_paths:
                inittab_sysinit_paths.append(rel)
    dangling = []
    for p in all_files:
        if not p.is_symlink():
            continue
        try:
            target = os.readlink(p)
        except OSError:
            continue
        resolved = (root / target.lstrip("/")) if target.startswith("/") else (p.parent / target)
        if not resolved.exists():
            dangling.append({"path": p.relative_to(root).as_posix(),
                             "target": target})
    defaults_snippet = []
    defaults = root / "etc/system_defaults"
    if defaults.is_file():
        try:
            lines = defaults.read_text(encoding="utf-8", errors="ignore").splitlines()
            defaults_snippet = [x.strip()[:300] for x in lines
                                if any(k in x.lower() for k in
                                       ("http_admin", "admin_password"))][:20]
        except OSError:
            pass
    try:
        jnap_actions = discover_action_urls(root)[:40]
    except Exception:
        jnap_actions = []
    try:
        binary_http_hints = workspace.search_strings(
            "httpd", glob="**/*", limit=20)["matches"]
    except Exception:
        binary_http_hints = []
    elf_arch_hints = []
    for p in all_files:
        if not (p.name in ("httpd", "lighttpd", "busybox", "dropbear")
                or "httpd" in p.name.lower()):
            continue
        try:
            data = p.read_bytes()[:24]
        except OSError:
            continue
        if data[:4] != b"\x7fELF" or len(data) < 20:
            continue
        endian_name = "big-endian" if data[5] == 2 else "little-endian"
        machine = int.from_bytes(data[18:20], "big" if data[5] == 2 else "little")
        arch = {3: "x86", 8: "MIPS", 20: "PowerPC", 21: "PowerPC64",
                40: "ARM", 183: "AArch64", 62: "x86_64"}.get(
                    machine, f"ELF-machine-{machine}")
        width = "32" if data[4] == 1 else "64"
        elf_arch_hints.append({"path": p.relative_to(root).as_posix(),
                               "arch": f"{arch}-{width}-{endian_name}"})
    nvram_defaults = [p.relative_to(root).as_posix() for p in all_files
                      if "nvram" in p.name.lower() and
                      ("default" in p.name.lower() or "nvram" == p.name.lower())][:20]
    nvram_admin_lines = []
    for rel in nvram_defaults[:3]:
        try:
            for line in (root / rel).read_text(encoding="utf-8", errors="ignore").splitlines():
                low = line.lower()
                if ("admin" in low or "password" in low) and "=" in line:
                    nvram_admin_lines.append(line.strip()[:300])
                    if len(nvram_admin_lines) >= 30:
                        break
        except OSError:
            pass
    nvram_network_lines = []
    for rel in nvram_defaults[:3]:
        try:
            for line in (root / rel).read_text(encoding="utf-8", errors="ignore").splitlines():
                key = line.split("=", 1)[0].strip().lower()
                if key in ("lan_ipaddr", "lan_netmask", "lan_proto",
                           "wan_mode", "wan_proto"):
                    nvram_network_lines.append(line.strip()[:200])
        except OSError:
            pass
    login_page_candidates = [p.relative_to(root).as_posix() for p in all_files
                             if "login" in p.name.lower() and
                             p.suffix.lower() in (".asp", ".html", ".htm", ".php",
                                                  ".cgi", ".js")][:20]
    candidate_sources: dict[str, list[str]] = {}
    for name in init_scripts:
        candidate_sources.setdefault("etc/init.d/" + name, []).append("etc/init.d")
    for rel in rc_scripts:
        candidate_sources.setdefault(rel, []).append("etc/rc.d")
    for rel in etc_ro_init_scripts:
        candidate_sources.setdefault(rel, []).append("etc_ro/init.d")
    for rel in alternate_init_scripts:
        candidate_sources.setdefault(rel, []).append("alternate_init.d")
    for rel in alternate_rc_scripts:
        candidate_sources.setdefault(rel, []).append("alternate_rc.d")
    for rel in inittab_sysinit_paths:
        candidate_sources.setdefault(rel, []).append("inittab:sysinit")
    startup_candidates = []
    for rel, sources in candidate_sources.items():
        try:
            script_text = (root / rel).read_bytes()[:20000].decode(
                "utf-8", "ignore")
        except OSError:
            script_text = ""
        score, reasons = score_startup_candidate(rel, script_text)
        startup_candidates.append({
            "path": rel, "name": Path(rel).name,
            "sources": sorted(set(sources)), "score": score,
            "reasons": reasons,
            "exists": bool((root / rel).is_file() or (root / rel).is_symlink()),
        })
    # Some ARM firmwares (ASUS/TEW) have no rcS/inittab and boot a monolithic
    # /sbin/rc ELF.  Only use it as a fallback so existing rcS selection wins.
    if not startup_candidates or max(c["score"] for c in startup_candidates) <= 2:
        for rel in ("sbin/rc", "sbin/init", "linuxrc"):
            path = root / rel
            if not (path.is_file() or path.is_symlink()):
                continue
            if not any(c["path"] == rel for c in startup_candidates):
                try:
                    script_text = path.read_bytes()[:20000].decode(
                        "utf-8", "ignore")
                except OSError:
                    script_text = ""
                score, reasons = score_startup_candidate(rel, script_text)
                score = max(score, 8)
                reasons.append("primary-init")
                startup_candidates.append({
                    "path": rel, "name": Path(rel).name,
                    "sources": ["primary-init"], "score": score,
                    "reasons": reasons, "exists": True,
                })
            break
    startup_candidates.sort(key=lambda c: (-c["score"], len(c["path"]), c["path"]))
    runtime_profiles = detect_runtime_profiles(root)
    network_host_hints = extract_network_host_hints(root, all_files)
    login_form_hints = extract_login_form_hints(root, login_page_candidates)
    try:
        from mango.analysis.login_request_hints import (
            extract_login_request_hints,
        )
        login_request_hints = extract_login_request_hints(
            root, login_page_candidates)
    except Exception:                                      # noqa: BLE001
        login_request_hints = []
    return {
        "all_files_count": len(all_files),
        "keyword_files": keyword_files[:80],
        "init_scripts": init_scripts,
        "init_dirs": init_dirs,
        "etc_ro_init_scripts": etc_ro_init_scripts,
        "alternate_init_scripts": alternate_init_scripts,
        "alternate_rc_scripts": alternate_rc_scripts,
        "rc_scripts": rc_scripts,
        "inittab_lines": inittab_lines,
        "inittab_sysinit_paths": inittab_sysinit_paths,
        "startup_candidates": startup_candidates[:50],
        "runtime_profiles": runtime_profiles,
        "network_host_hints": network_host_hints,
        "binary_http_hints": binary_http_hints,
        "elf_arch_hints": elf_arch_hints[:30],
        "nvram_defaults": nvram_defaults,
        "nvram_admin_lines": nvram_admin_lines,
        "nvram_network_lines": nvram_network_lines,
        "login_page_candidates": login_page_candidates,
        "login_form_hints": login_form_hints,
        "login_request_hints": login_request_hints,
        "dangling_symlinks": dangling[:50],
        "system_defaults_admin_lines": defaults_snippet,
        "jnap_action_urls": jnap_actions,
        "note": "generic keyword index; read candidate files to confirm",
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default="local-model/config.local.7b.live.json")
    parser.add_argument("--rootfs", required=True)
    parser.add_argument("--max-rounds", type=int, default=14)
    parser.add_argument("--goal", default=None)
    parser.add_argument("--result", default="")
    args = parser.parse_args(argv)
    config = json.loads(Path(args.config).read_text(encoding="utf-8-sig"))
    agent = DiscoveryAgent(
        config, DiscoveryWorkspace(args.rootfs), max_rounds=args.max_rounds,
        log=print, **({"goal": args.goal} if args.goal else {}))
    result = agent.run()
    text = json.dumps(result, ensure_ascii=False, indent=2)
    if args.result:
        Path(args.result).write_text(text, encoding="utf-8")
    print(text[-2000:])
    return 0 if result["status"] == "adapter_proposed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
