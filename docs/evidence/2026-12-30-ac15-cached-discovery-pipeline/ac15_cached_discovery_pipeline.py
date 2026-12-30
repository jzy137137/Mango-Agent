import copy
import hashlib
import json
import os
import sys
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, "/home/vboxuser/mango-agent")
from mango.dynamic import new_firmware_pipeline as pipeline
from mango.dynamic.evidence_validator import validate_pipeline_result


ROOTFS = "/home/vboxuser/ac15-cached-replay/rootfs"
REPORTS = "/home/vboxuser/ac15-cached-replay/reports"
BINARY = ROOTFS + "/bin/httpd"
OUTDIR = Path("/home/vboxuser/ac15-cached-replay/out")
DISCOVERY = Path("/tmp/ac15-v3-discovery.json")
ACCEPTED_V3 = Path("/tmp/ac15-v3-accepted.json")
CONFIG = Path("/tmp/ac15-cached-replay-config.json")
SUMMARY = Path("/tmp/ac15-cached-pipeline-summary.json")


class ReplayChat:
    """Return the recorded v3 accepted adapter once; never call a model."""

    def __init__(self, accepted_payload):
        self.accepted_payload = accepted_payload
        self.calls = 0
        self.returned = 0

    def usage_summary(self):
        return {"calls": self.returned, "total_tokens": 0}

    def __call__(self, _config, _messages, **_kwargs):
        self.calls += 1
        if self.calls == 1:
            self.returned += 1
            return json.dumps(self.accepted_payload, ensure_ascii=False)
        raise RuntimeError(
            "unexpected additional LLM call during cached pipeline replay")


summary = {
    "schema": "mango-ac15-cached-discovery-pipeline/1",
    "label": ("final-code pipeline replay from cached v3 discovery and "
              "cached v3 repair response; no network LLM calls"),
    "rootfs": ROOTFS,
    "reports": REPORTS,
    "binary": BINARY,
    "arch": "armel",
    "support_profile_enabled": False,
    "runtime_profiles_enabled": False,
    "auto_hints_enabled": False,
    "coverage_feedback_enabled": False,
    "init_runtime_probe_enabled": False,
    "firmagent_assist_enabled": False,
    "service_identity_gate": False,
    "service_identity_record": True,
    "runtime_asset_roots": os.environ.get("MANGO_PROBE_ASSET_ROOTS", ""),
    "fresh_discovery_performed": False,
    "fresh_repair_performed": False,
    "new_llm_calls": 0,
}
started = time.monotonic()
chat = None

try:
    cached = json.loads(DISCOVERY.read_text(encoding="utf-8-sig"))
    discovery_sha = hashlib.sha256(DISCOVERY.read_bytes()).hexdigest()
    accepted_payload = json.loads(ACCEPTED_V3.read_text(encoding="utf-8-sig"))
    chat = ReplayChat(accepted_payload)
    summary["discovery_replay"] = {
        "reused_from": "docs/evidence/2026-12-30-ac15-full-pipeline-v3/out/discovery.json",
        "sha256": discovery_sha,
        "source": "cached v3 staged discovery and proposed adapter",
        "not_a_fresh_discovery": True,
        "new_llm_calls": 0,
    }
    summary["cached_repair_replay"] = {
        "reused_from": "docs/evidence/2026-12-30-ac15-full-pipeline-v3/out/accepted-adapter.json",
        "sha256": hashlib.sha256(ACCEPTED_V3.read_bytes()).hexdigest(),
        "source": "recorded v3 accepted adapter returned by the first repair chat call",
        "not_a_fresh_llm_repair": True,
        "replayed_chat_calls": 1,
    }

    CONFIG.write_text(json.dumps({
        "llm_base_url": "http://127.0.0.1:9/v1",
        "llm_model": "cached-replay-no-model",
        "api_key_env": "",
        "offline_mode": True,
        "local_model": True,
    }, ensure_ascii=False, indent=2), encoding="utf-8")

    def replay_discovery(_rootfs, _config_path, *, log=print,
                         use_support_profile=True,
                         use_runtime_profiles=True):
        print("[replay] returning cached v3 discovery; no model call", flush=True)
        return copy.deepcopy(cached)

    pipeline.runner.discover_runtime_adapter = replay_discovery
    result = pipeline.run_local_pipeline(
        ROOTFS, REPORTS, BINARY, str(CONFIG), outdir=str(OUTDIR),
        acceptance=None, hints=[], host=None, port=80, arch="armel",
        timeout=4.0, max_payloads=6, auto_endpoint=True,
        max_rounds=4, max_calls=1, max_total_tokens=1,
        repair_max_tokens=3000, chat=chat, evidence_dir=None,
        auto_hints_enabled=False, log=print,
        use_support_profile=False, use_runtime_profiles=False,
        coverage_feedback=False, init_runtime_probe=False,
        firmagent_assist=False, service_identity_gate=False,
        service_identity_record=True)

    accepted = result.get("accepted_adapter") or {}
    accepted_equal = None
    if ACCEPTED_V3.is_file():
        accepted_equal = accepted == json.loads(
            ACCEPTED_V3.read_text(encoding="utf-8-sig"))
    accepted_sha = hashlib.sha256(json.dumps(
        accepted, ensure_ascii=False, sort_keys=True,
        separators=(",", ":")).encode("utf-8")).hexdigest()
    result["discovery_replay"] = {
        **summary["discovery_replay"],
        "accepted_adapter_structural_equal_to_v3": accepted_equal,
        "accepted_adapter_canonical_sha256": accepted_sha,
    }
    result["cached_repair_replay"] = {
        **summary["cached_repair_replay"],
        "replayed_chat_calls": chat.calls,
    }
    OUTDIR.mkdir(parents=True, exist_ok=True)
    (OUTDIR / "result-replay.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")

    verdicts = Counter()
    for record in result.get("records") or []:
        for key, value in (record.get("dynamic_verdicts") or {}).items():
            verdicts[key] += int(value or 0)
    restarts = result.get("service_restarts") or []
    summary.update({
        "stage": result.get("stage"),
        "status": result.get("status"),
        "record_count": result.get("record_count"),
        "positive_count": result.get("positive_count"),
        "positive_functions": result.get("positive_functions"),
        "service_restart_count": len(restarts),
        "report_restart_count": sum(
            1 for item in restarts if item.get("scope") == "report"),
        "chain_restart_count": sum(
            1 for item in restarts if item.get("scope") == "chain"),
        "service_restarts": [
            {
                "scope": item.get("scope"),
                "before_folder": item.get("before_folder"),
                "before_chain_index": item.get("before_chain_index"),
                "function": item.get("function"),
                "status": item.get("status"),
                "ok": item.get("ok"),
                "identity_verified": (item.get("service_identity") or {}).get(
                    "verified"),
            }
            for item in restarts
        ],
        "verdict_totals": dict(verdicts),
        "dynamic_support_profile_enabled": result.get(
            "dynamic_support_profile_enabled"),
        "dynamic_profiles_used": result.get("dynamic_profiles_used"),
        "runtime_assisted": (result.get("pipeline") or {}).get(
            "runtime_assisted"),
        "runtime_repair": result.get("runtime_repair"),
        "pipeline_metadata": {
            key: (result.get("pipeline") or {}).get(key)
            for key in (
                "mode", "profile_assisted", "support_profile_used",
                "runtime_profiles_used", "auto_hints_used",
                "init_runtime_probe_enabled", "runtime_assisted",
                "runtime_assistance", "budget",
            )
        },
        "accepted_adapter_structural_equal_to_v3": accepted_equal,
        "accepted_adapter_canonical_sha256": accepted_sha,
        "replayed_chat_calls": chat.calls,
        "network_llm_calls": 0,
    })

    truth = json.loads(Path(
        "/home/vboxuser/mango-agent/data/truth-ac15.json").read_text(
            encoding="utf-8"))
    truth_functions = {str(name).lower() for name in truth.get("functions", {})}
    record_functions = {
        str(record.get("function") or "").lower()
        for record in result.get("records") or []
    }
    positive_functions = {
        str(name).lower() for name in result.get("positive_functions") or []
    }
    tested = sorted(truth_functions & record_functions)
    untested = sorted(truth_functions - record_functions)
    found = sorted(truth_functions & positive_functions)
    missed = sorted(truth_functions - positive_functions - set(untested))
    not_in_truth = sorted(positive_functions - truth_functions)
    truth_comparison = {
        "schema": "mango-ac15-cached-discovery-pipeline-truth-context/1",
        "warning": ("runtime-assisted cached discovery/repair pipeline replay; "
                    "not strict and not a fresh discovery or fresh LLM repair"),
        "truth_total": len(truth_functions),
        "truth_tested": len(tested),
        "truth_found_functions": found,
        "truth_missed_functions": missed,
        "truth_untested_functions": untested,
        "truth_found_count": len(found),
        "truth_recall_on_tested": (
            round(len(found) / len(tested), 4) if tested else None),
        "all_positive_functions": result.get("positive_functions") or [],
        "positive_functions_not_in_truth": not_in_truth,
        "verdict_totals": dict(verdicts),
        "record_count": result.get("record_count"),
        "positive_count": result.get("positive_count"),
        "service_restarts": len(restarts),
        "precision": None,
    }
    (OUTDIR / "truth-comparison.json").write_text(
        json.dumps(truth_comparison, ensure_ascii=False, indent=2),
        encoding="utf-8")
    summary["truth"] = {
        key: truth_comparison.get(key)
        for key in (
            "truth_total", "truth_tested", "truth_found_count",
            "truth_recall_on_tested", "truth_untested_functions",
            "truth_missed_functions", "precision",
        )
    }

    try:
        validation = validate_pipeline_result(result, directory=OUTDIR)
        (OUTDIR / "validation.json").write_text(
            json.dumps(validation, ensure_ascii=False, indent=2),
            encoding="utf-8")
        summary["validation"] = {
            "ok": validation.get("ok"),
            "errors": validation.get("errors"),
            "warnings": validation.get("warnings"),
            "checked": validation.get("checked"),
        }
    except Exception as exc:  # noqa: BLE001
        summary["validation"] = {
            "ok": False,
            "error": f"{type(exc).__name__}: {exc}",
        }
except Exception as exc:  # noqa: BLE001
    summary["exception"] = f"{type(exc).__name__}: {exc}"
finally:
    summary["replayed_chat_calls"] = chat.calls if chat else 0
    summary["network_llm_calls"] = 0
    summary["elapsed_s"] = round(time.monotonic() - started, 1)
    summary["generated_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    SUMMARY.write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=True, indent=2), flush=True)
