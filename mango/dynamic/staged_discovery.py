"""Staged Discovery Agent MVP.

The open-ended tool loop in discovery_agent.py let Qwen2.5-7B get lost in
repetition.  This module turns the same problem into narrow, single-question
chart calls:

  1. choose an HTTP/web service init script from the generic briefing
  2. read its first 5000 characters
  3. ask the model to extract ONLY facts explicitly present in that text
  4. expose the facts for a later adapter composer / executor
"""
from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

from mango.dynamic.discovery_agent import DiscoveryWorkspace, build_rootfs_briefing
from mango.dynamic.runtime_agent import (
    RuntimeAgentError, chat_completion, extract_json_object,
)


FACT_KEYS = ("service_binary", "library_paths", "sourced_files", "config_files",
             "runtime_dirs", "syscfg_keys", "admin_auth_related",
             "missing_paths", "service_entrypoints", "notes")


def choose_service_script(briefing: dict) -> str | None:
    """Pick the most likely admin HTTP/web service script (generic names)."""
    words = ("httpd", "http", "web", "lighttpd", "nginx", "uhttpd")
    init_paths = ["etc/init.d/" + n for n in (briefing.get("init_scripts") or [])]
    rc_paths = list(briefing.get("rc_scripts") or [])
    direct = [p for p in init_paths + rc_paths
              if any(w in p.rsplit("/", 1)[-1].lower() for w in words)]
    if direct:
        direct.sort(key=lambda p: (
            0 if "httpd" in p.lower() or "http" in p.lower() else 1,
            len(p), p))
        return direct[0]
    # Older routers often only have /etc/rc.d/rcS plus binary launchers.
    # rcS is a conservative generic starting point; the briefing separately
    # carries binary_http_hints such as sbin/rc -> "httpd &".
    rcs = [p for p in rc_paths if p.rsplit("/", 1)[-1].lower() == "rcs"]
    if rcs:
        return rcs[0]
    if rc_paths:
        return rc_paths[0]
    return None


class StagedDiscoveryAgent:
    def __init__(self, config, workspace: DiscoveryWorkspace, *,
                 log=None, chat=None, max_text=5000):
        self.config = config
        self.workspace = workspace
        self.log = log or (lambda *a, **k: None)
        self.chat = chat or chat_completion
        self.max_text = max_text
        self.briefing = build_rootfs_briefing(workspace)

    def extract_service_facts(self, service_script: str) -> dict:
        text_result = self.workspace.read_text(service_script, 0, self.max_text)
        if text_result.get("error"):
            raise RuntimeAgentError(text_result["error"])
        system = (
            "You are a static firmware fact extractor. Read the shown init "
            "script and return ONLY one JSON object. Do not invent facts that "
            "are not explicitly in the text. Fields: service_binary "
            "(string|null), library_paths (list), sourced_files (list), "
            "config_files (list), runtime_dirs (list), syscfg_keys (list), "
            "admin_auth_related (list), missing_paths (list, inferred only "
            "when text says a path is absent/creates it), service_entrypoints "
            "(list of paths/commands that launch the service), notes (list). "
            "Prefer exact strings observed. If unsure use [] or null."
        )
        extra = {
            "rc_scripts": self.briefing.get("rc_scripts", []),
            "inittab_lines": self.briefing.get("inittab_lines", []),
            "binary_http_hints": [
                {"path": h.get("path"), "text": str(h.get("text", ""))[:200]}
                for h in self.briefing.get("binary_http_hints", [])[:20]
            ],
        }
        user_text = (text_result["text"] + "\n\nADDITIONAL GENERIC INDEX "
                     "(verify before use):\n" +
                     json.dumps(extra, ensure_ascii=False))
        messages = [{"role": "system", "content": system},
                    {"role": "user", "content": user_text}]
        reply = self.chat(self.config, messages,
                          max_tokens=int(self.config.get("staged_facts_max_tokens", 700)))
        facts = extract_json_object(reply)
        return {
            "service_script": service_script,
            "text_chars": len(text_result.get("text", "")),
            "text_truncated": text_result.get("truncated"),
            "facts": {k: facts.get(k) for k in FACT_KEYS},
            "other": {k: v for k, v in facts.items() if k not in FACT_KEYS},
        }

    def run(self) -> dict:
        started = time.time()
        service_script = choose_service_script(self.briefing)
        if not service_script:
            return {"status": "no_service_script",
                    "briefing": self.briefing}
        self.log(f"[staged-discovery] service script: {service_script}")
        try:
            result = self.extract_service_facts(service_script)
        except Exception as exc:
            return {"status": "fact_extraction_error",
                    "service_script": service_script,
                    "error": f"{type(exc).__name__}: {exc}",
                    "elapsed_s": round(time.time() - started, 1)}
        result.update({"status": "facts_extracted",
                       "elapsed_s": round(time.time() - started, 1),
                       "briefing": {k: self.briefing.get(k) for k in (
                           "all_files_count", "init_scripts", "dangling_symlinks",
                           "system_defaults_admin_lines", "jnap_action_urls",
                           "rc_scripts", "inittab_lines", "binary_http_hints",
                           "elf_arch_hints", "nvram_defaults", "nvram_admin_lines",
                           "login_page_candidates")}})
        return result


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default="local-model/config.local.7b.live.json")
    parser.add_argument("--rootfs", required=True)
    parser.add_argument("--result", default="")
    args = parser.parse_args(argv)
    config = json.loads(Path(args.config).read_text(encoding="utf-8-sig"))
    agent = StagedDiscoveryAgent(config, DiscoveryWorkspace(args.rootfs), log=print)
    result = agent.run()
    text = json.dumps(result, ensure_ascii=False, indent=2)
    if args.result:
        Path(args.result).write_text(text, encoding="utf-8")
    print(text[-2000:])
    return 0 if result["status"] == "facts_extracted" else 1


if __name__ == "__main__":
    raise SystemExit(main())
