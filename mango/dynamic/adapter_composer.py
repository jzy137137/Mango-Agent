"""Compose a draft adapter from StagedDiscoveryAgent facts, then ground-check it."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from mango.dynamic.discovery_agent import DiscoveryWorkspace, validate_adapter
from mango.dynamic.runtime_agent import (
    RuntimeAgentError, chat_completion, extract_json_object,
)
from mango.dynamic.staged_discovery import StagedDiscoveryAgent


SYSTEM_PROMPT = (
    "You are Mango Adapter Composer. From ONLY the supplied firmware evidence, "
    "propose a conservative adapter JSON. Output ONLY one JSON object with: "
    "name, goal, probe (non-empty list of {name,kind,args}), actions "
    "(non-empty list of {name,description,preconditions,effect,"
    "steps:[{kind,args}],evidence:[paths]}). Use minimal evidence-backed "
    "actions. Do not invent a full exploit; the goal is to start the main HTTP "
    "service, satisfy its runtime dependencies/admin auth, then reach an "
    "authenticated request. Do not output prose. Every evidence path and every "
    "step must reference an explicit observed path or a supported operation. "
    "Allowed step kinds ONLY: mkdir{path}, symlink{link,target}, "
    "symlink_glob{glob,dest_dir}, copy_file{src,dst}, copy_tree{src,dst}, "
    "copy_host_file{src,dst}, "
    "patch_file{path,offset,hex}, "
    "write_text{path,text}, chroot_exec{argv,env?,stdout_to?}, "
    "start_process{argv,env?}, wait_port{port,host?}, wait_path{path,timeout?}, "
    "http_request{method,path,port?,host?,headers,body,auth}, "
    "ensure_dummy_interface{name,cidr}. "
    "Do NOT use ensure_dir/exec/file_exists or other named kinds; use mkdir, "
    "start_process, http_request etc. Evidence entries must be literal file "
    "paths that appear in facts/briefing, not description strings. "
    "binary_http_hints are strings extracted from binaries and can name "
    "service launch commands; rc_scripts/inittab_lines are startup entries. "
    "startup_candidates are scored candidates (name/content/reasons); prefer "
    "the highest-scoring entry that mentions the HTTP service. "
    "probe is descriptive only; probe entries are NOT executed by the "
    "adapter executor and do NOT satisfy acceptance. Every HTTP request "
    "that must actually run (including a login/reachability probe) must "
    "appear as a step under actions, not only under probe. If you put an "
    "http_request in probe, duplicate the intended executable request in "
    "the relevant action. "
    "runtime_profiles are human-verified runtime prerequisites for this "
    "firmware family; use their required_steps and host_assets to add missing "
    "copy_tree / copy_host_file / ensure_dummy_interface / start_process env / "
    "wait_path / host parameters. "
    "Before chroot_exec/start_process, copy an appropriate host qemu-*-static "
    "into /qemu-*-static with copy_host_file if the rootfs lacks one. "
    "elf_arch_hints state the target architecture; choose the matching qemu. "
    "chroot_exec argv is the target program only: the executor automatically "
    "prepends the rootfs qemu-*-static, so never include qemu in argv. "
    "Use start_process for a daemon/long-running service; use chroot_exec for "
    "one-shot commands. If nvram_defaults contains a stock nvram default, "
    "consider bootstrapping its runtime conf (e.g. var/etc/nvram.conf). If a "
    "login page exists, inspect its form fields; HTTP 200 on / is not "
    "authenticated acceptance by itself. login_form_hints are deterministic "
    "form field and page-JS encoding observations: use the observed action, "
    "method, fields, hidden fields and base64_fields instead of assuming "
    "plaintext credentials are accepted. login_request_hints are deterministic "
    "JS/HTML observations of a login submission: use their endpoint, method, "
    "fields and transforms (for example md5) and page-declared defaults; do "
    "not POST an empty body to a login page when a submit endpoint is observed. "
    "If a login form/submit hint exists but no credential_hints or "
    "page-declared defaults are available, and the observed form requires "
    "runtime values (nonce/captcha/hash) that cannot be derived statically, "
    "do NOT fabricate credentials and do NOT claim authentication. In that "
    "case emit exactly one conservative http_request to the single observed "
    "login route (prefer the submit action) as a reachability probe, and "
    "describe the goal as reachability rather than authenticated access. Do "
    "not include both a login-page GET and a login submit in that initial "
    "adapter; a later repair round may add auth only from observed evidence. "
    "If nvram_network_lines show "
    "lan_ipaddr/lan_netmask and br0 is referenced, use ensure_dummy_interface "
    "with that CIDR before starting the HTTP server."
)


def _evidence_paths(value):
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        out = []
        for item in value:
            out.extend(_evidence_paths(item))
        return out
    if isinstance(value, dict):
        out = []
        for key in ("paths", "path", "file"):
            if key in value:
                out.extend(_evidence_paths(value[key]))
        return out
    return []


class AdapterComposer:
    def __init__(self, config, workspace: DiscoveryWorkspace, *,
                 log=None, chat=None):
        self.config = config
        self.workspace = workspace
        self.log = log or (lambda *a, **k: None)
        self.chat = chat or chat_completion

    def compose(self, staged_result: dict) -> dict:
        payload = {
            "facts": staged_result.get("facts", {}),
            "briefing": {
                "dangling_symlinks": staged_result.get("briefing", {}).get(
                    "dangling_symlinks", [])[:25],
                "network_host_hints": staged_result.get("briefing", {}).get(
                    "network_host_hints", [])[:20],
                "system_defaults_admin_lines": staged_result.get("briefing", {}).get(
                    "system_defaults_admin_lines", []),
                "jnap_action_urls": staged_result.get("briefing", {}).get(
                    "jnap_action_urls", [])[:20],
                "rc_scripts": staged_result.get("briefing", {}).get(
                    "rc_scripts", []),
                "inittab_lines": staged_result.get("briefing", {}).get(
                    "inittab_lines", []),
                "startup_candidates": staged_result.get("briefing", {}).get(
                    "startup_candidates", []),
                "runtime_profiles": staged_result.get("briefing", {}).get(
                    "runtime_profiles", []),
                "binary_http_hints": [
                    {"path": h.get("path"), "text": str(h.get("text", ""))[:200]}
                    for h in staged_result.get("briefing", {}).get(
                        "binary_http_hints", [])[:20]
                ],
                "elf_arch_hints": staged_result.get("briefing", {}).get(
                    "elf_arch_hints", []),
                "nvram_defaults": staged_result.get("briefing", {}).get(
                    "nvram_defaults", []),
                "nvram_admin_lines": staged_result.get("briefing", {}).get(
                    "nvram_admin_lines", []),
                "nvram_network_lines": staged_result.get("briefing", {}).get(
                    "nvram_network_lines", []),
                "login_page_candidates": staged_result.get("briefing", {}).get(
                    "login_page_candidates", []),
                "login_form_hints": staged_result.get("briefing", {}).get(
                    "login_form_hints", []),
                "login_request_hints": staged_result.get("briefing", {}).get(
                    "login_request_hints", []),
            },
            "goal": "propose a bootstrap/auth adapter for the main HTTP/JNAP service",
        }
        context = staged_result.get("structured_context") or {}
        plan = context.get("minimal_startup_plan") or {}
        if plan:
            payload["startup_plan"] = {
                "service_script": context.get("service_script"),
                "service_critical": context.get("service_critical") or [],
                "minimal_startup_script": plan.get("script"),
                "suppression_manifest": plan.get("suppression_manifest") or [],
                "note": plan.get("note"),
            }
        support = staged_result.get("support_profile")
        if support:
            payload["support_profile"] = support
        messages = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": json.dumps(payload, ensure_ascii=False)},
        ]
        base_tokens = int(self.config.get(
            "adapter_composer_max_tokens", 2000))
        adapter = None
        for attempt in range(3):
            try:
                reply = self.chat(
                    self.config, messages,
                    max_tokens=base_tokens * (attempt + 1))
                raw = extract_json_object(reply)
                adapter = validate_adapter(raw)
                break
            except Exception as exc:
                if (attempt < 2
                        and "truncated" in f"{type(exc).__name__}: {exc}".lower()):
                    continue
                return {"status": "adapter_invalid",
                        "error": f"{type(exc).__name__}: {exc}"}
        warnings = self.grounding_warnings(adapter)
        return {"status": "adapter_proposed", "adapter": adapter,
                "warnings": warnings, "accepted": not warnings}

    def grounding_warnings(self, adapter: dict) -> list[str]:
        warnings = []
        for i, action in enumerate(adapter.get("actions", [])):
            name = action.get("name", f"#{i}")
            for path in _evidence_paths(action.get("evidence")):
                if not isinstance(path, str):
                    warnings.append(f"{name}: non-string evidence path")
                    continue
                if "${" in path or "*" in path:
                    warnings.append(f"{name}: unresolved/template evidence path {path!r}")
                elif not self.workspace.stat_path(path.lstrip("/")).get("exists"):
                    warnings.append(f"{name}: evidence path does not exist: {path}")
            if not action.get("evidence"):
                warnings.append(f"{name}: no evidence paths")
        return warnings


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default="local-model/config.local.7b.live.json")
    parser.add_argument("--rootfs", required=True)
    parser.add_argument("--result", default="")
    args = parser.parse_args(argv)
    config = json.loads(Path(args.config).read_text(encoding="utf-8-sig"))
    workspace = DiscoveryWorkspace(args.rootfs)
    staged = StagedDiscoveryAgent(config, workspace, log=print).run()
    if staged.get("status") != "facts_extracted":
        result = {"status": "fact_stage_failed", "staged": staged}
    else:
        comp = AdapterComposer(config, workspace, log=print).compose(staged)
        result = {"staged": staged, **comp}
    text = json.dumps(result, ensure_ascii=False, indent=2)
    if args.result:
        Path(args.result).write_text(text, encoding="utf-8")
    print(text[-2000:])
    return 0 if result.get("status") == "adapter_proposed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
