"""Prototype: let DeepSeek investigate AC68U runtime prerequisites with tools."""
import base64
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = "D:\\chatgpt\\mango-agent"
OUT = Path(ROOT) / "runs" / "deepseek-analyst-v4"
OUT.mkdir(parents=True, exist_ok=True)
TARGET = "vboxuser@192.168.56.101"
KNOWN = r"D:\chatgpt\mango-agent\runs\dir816l-2.06-analysis\known_hosts.txt"
ROOTFS = "/home/vboxuser/cross-fw/asus-rt-ac68u-heldout/rootfs"
REMOTE = "/home/vboxuser/mango-agent"
LEDGER = "runs/deepseek_analyst_ac68u_v4_ledger.json"
MAX_CALLS = 60
MAX_TOKENS = 600000


def ssh(script: str, timeout: int = 120):
    script = script.replace("\r\n", "\n").replace("\r", "\n")
    p = subprocess.run(
        ["ssh", "-o", "StrictHostKeyChecking=no", "-o",
         f"UserKnownHostsFile={KNOWN}", TARGET, "bash -s"],
        input=script.encode("utf-8"), capture_output=True, timeout=timeout)
    return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")


def scp(local: Path, remote: str):
    p = subprocess.run(
        ["scp", "-q", "-o", "StrictHostKeyChecking=no", "-o",
         f"UserKnownHostsFile={KNOWN}", str(local), f"{TARGET}:{remote}"],
        capture_output=True, text=True)
    if p.returncode:
        raise RuntimeError("scp failed: " + p.stderr[:300])


def run_shell(command: str):
    inner = "cd " + REMOTE + "\n" + command + "\n"
    b64 = base64.b64encode(inner.encode("utf-8")).decode("ascii")
    wrapper = (
        f"echo {b64} | base64 -d > /tmp/ds_autoprobe_cmd.sh\n"
        "echo jzy137137 | sudo -S -p '' timeout 70 bash /tmp/ds_autoprobe_cmd.sh\n"
    )
    try:
        rc, out, err = ssh(wrapper, timeout=90)
    except subprocess.TimeoutExpired:
        return {"exit_code": 124, "stdout": "", "stderr": "ssh command timed out (90s)"}
    text = out + (("\n[stderr]\n" + err) if err else "")
    if len(text) > 7000:
        text = text[:3000] + "\n...[truncated]...\n" + text[-3000:]
    return {"exit_code": rc, "stdout": text}


def compact_result(d: dict):
    hist = d.get("history") or []
    last = hist[-1] if hist else {}
    step = last.get("step") or {}
    args = step.get("args") or {}
    last_compact = {
        "action": last.get("action"),
        "kind": step.get("kind"),
        "args": json.dumps(args, ensure_ascii=False)[:600],
        "result": json.dumps(last.get("result"), ensure_ascii=False)[:600],
        "error": last.get("error"),
    }
    tails = []
    for t in (d.get("process_tails") or [])[-2:]:
        tails.append({"pid": t.get("pid"), "rc": t.get("returncode"),
                      "output": (t.get("output") or "")[-1500:]})
    return {
        "status": d.get("status"),
        "failed_action": d.get("failed_action"),
        "warnings": (d.get("warnings") or [])[:6],
        "acceptance": d.get("acceptance"),
        "last_history": last_compact,
        "tails": tails,
    }


FALLBACK_PATHS = ("/login.cgi", "/index.asp", "/login.asp", "/index.html",
                  "/Main_Login.asp")


def _run_adapter_once(adapter: dict):
    local = OUT / "current_adapter.json"
    local.write_text(json.dumps(adapter, ensure_ascii=False, indent=2), encoding="utf-8")
    scp(local, "/tmp/ds_autoprobe_adapter.json")
    script = f'''
cd {REMOTE}
echo jzy137137 | sudo -S -p '' env PYTHONPATH={REMOTE} timeout 300 python3 -m mango.dynamic.adapter_executor --rootfs {ROOTFS} --adapter /tmp/ds_autoprobe_adapter.json --snapshot --allow-host-source /home/vboxuser --result /tmp/ds_autoprobe_result.json > /tmp/ds_autoprobe.log 2>&1
echo $? > /tmp/ds_autoprobe.rc
'''
    ssh(script)
    _, raw, _ = ssh("cat /tmp/ds_autoprobe_result.json")
    try:
        d = json.loads(raw)
    except Exception:
        return {"status": "remote_error", "raw": raw[-1000:]}
    return d


def _failure_text(d: dict):
    hist = d.get("history") or []
    return json.dumps(hist[-1], ensure_ascii=False) if hist else json.dumps(d, ensure_ascii=False)


def _auto_repair(adapter: dict, d: dict):
    text = _failure_text(d)
    if "/dev/nvram: No such file or directory" in text:
        a = json.loads(json.dumps(adapter))
        a.setdefault("actions", []).insert(0, {
            "name": "ensure_devices",
            "steps": [{"kind": "write_text", "args": {"path": "dev/nvram", "text": ""}}],
        })
        return a, "add_empty_dev_nvram"
    if d.get("failed_action") == "start_httpd_service":
        hist = d.get("history") or []
        last = hist[-1] if hist else {}
        if (last.get("step") or {}).get("kind") == "wait_port" \
                and "timed out" in json.dumps(last.get("result")):
            a = json.loads(json.dumps(adapter))
            for act in a.get("actions", []):
                for s in act.get("steps", []):
                    if s.get("kind") == "wait_port":
                        cur = (s.setdefault("args", {}).get("timeout") or 0)
                        s["args"]["timeout"] = max(cur, 40)
            return a, "raise_wait_port_timeout_40"
    return None, None


def submit_adapter(adapter: dict):
    adapter = dict(adapter)
    adapter["acceptance"] = [{"kind": "http_status", "status": 200}]
    d = _run_adapter_once(adapter)
    if (d.get("status") == "step_failed"
            and d.get("failed_action") == "authenticated_http_request"):
        hist = d.get("history") or []
        err = (hist[-1].get("error") or "") if hist else ""
        if "RemoteDisconnected" in err:
            old_path = ""
            for act in adapter.get("actions", []):
                for s in act.get("steps", []):
                    if s.get("kind") == "http_request":
                        old_path = (s.get("args") or {}).get("path") or ""
            tried = []
            for path in FALLBACK_PATHS:
                if path == old_path:
                    continue
                a2 = json.loads(json.dumps(adapter))
                changed = False
                for act in a2.get("actions", []):
                    for s in act.get("steps", []):
                        if s.get("kind") == "http_request":
                            s.setdefault("args", {})["path"] = path
                            changed = True
                if not changed:
                    break
                d2 = _run_adapter_once(a2)
                tried.append(path)
                if (d2.get("acceptance") or {}).get("passed"):
                    comp = compact_result(d2)
                    comp["auto_fallback_from"] = old_path
                    comp["auto_fallback_path"] = path
                    comp["auto_fallback_tried"] = tried
                    return comp
            comp = compact_result(d)
            comp["auto_fallback_tried"] = tried
            return comp
    repairs = []
    for _ in range(3):
        repaired, reason = _auto_repair(adapter, d)
        if not repaired:
            break
        d = _run_adapter_once(repaired)
        repairs.append(reason)
        adapter = repaired
        if (d.get("acceptance") or {}).get("passed"):
            comp = compact_result(d)
            comp["auto_repairs"] = repairs
            return comp
    comp = compact_result(d)
    if repairs:
        comp["auto_repairs"] = repairs
    return comp


SYSTEM = (
    "You are DeepSeek Analyst, a firmware runtime debugging agent. Goal: make the "
    "supplied adapter reach HTTP 200 acceptance on a fresh firmware rootfs. You may "
    "inspect the Linux VM and rootfs. You have EXACTLY these tools; reply with EXACTLY "
    "ONE JSON object per turn, no prose, no markdown:\n"
    '1) {"tool":"shell","command":"<bash>"} -- runs as root on the VM, cwd repo, 70s limit, returns exit code/output.\n'
    '2) {"tool":"submit_adapter","adapter":{...}} -- runs full adapter with --snapshot and returns compressed result.\n'
    "Do not read /home/vboxuser/mango-agent/mango/dynamic or evidence/ docs: those contain "
    "other-firmware hints; solve from this rootfs and experiments. Do not use the internet.\n"
    "GENERIC DEBUG PLAYBOOK:\n"
    "1. First submit the supplied adapter unchanged to reproduce its real failure unless "
    "the supplied failure is already clear. Read the exact stderr/last_history.\n"
    "2. If an error names a missing file/path, create that path or the required file with "
    "a write_text/mkdir step and resubmit.\n"
    "3. If a daemon exits without listening, use strace -f -o /tmp/x.strace chroot "
    "ROOTFS /qemu-arm-static /usr/sbin/httpd (adjust binary path) and read the tail, "
    "looking for ENOENT, exit_group, or failing writes. Also try direct chroot execution.\n"
    "4. wait_port accepts an optional timeout argument in seconds (default 10). Slow "
    "qemu daemons may need 30-60 seconds. If wait_port timed out, raise timeout.\n"
    "5. If an HTTP request fails, inspect the webroot and endpoint logic with your tools. "
    "The executor may try generic alternative endpoints automatically after a fatal "
    "request failure; read the returned result.\n"
    "6. If certificate/config generation fails, create a minimal valid certificate/key "
    "or fix the config file; the error text usually names the missing file.\n"
    "7. Keep shell output targeted (stat, ls -la, head, tail, grep -m); avoid dumping "
    "hundreds of strings and do not re-read the same file.\n"
    "8. Use at most 3 shell calls between adapter submissions. After each submission read "
    "the result and change at least one thing that the failure names. Do not resubmit the "
    "same failed adapter unchanged.\n"
    "9. You have 30 turns and a 300k token budget. Be decisive and verify with tool results.\n"
    "Fresh rootfs is writable; a failed submit_adapter rolls back to the state before "
    "that submission, but shell changes remain. Any submitted adapter is a FULL adapter "
    "object, not a patch. Allowed step kinds: mkdir{path}, symlink{link,target}, "
    "symlink_glob{glob,dest_dir}, copy_file{src,dst}, copy_tree{src,dst}, "
    "copy_host_file{src,dst}, patch_file{path,offset,hex}, write_text{path,text}, "
    "chroot_exec{argv,env?}, start_process{argv,env?}, wait_port{port,host?,timeout?}, "
    "wait_path{path,timeout?}, http_request{method,path,port?,host?,headers,body,auth}, "
    "ensure_dummy_interface{name,cidr}. Acceptance is HTTP 200 via http_request. The "
    "executor auto-prepends the matching qemu binary for start_process/chroot_exec."
)


def first_user():
    initial = json.loads(Path("runs/runtime-agent-smoke/ac68u_adapter1b.json").read_text(encoding="utf-8"))
    return {
        "rootfs": ROOTFS,
        "service_script": "sbin/rc",
        "httpd": ROOTFS + "/usr/sbin/httpd",
        "initial_adapter": initial,
        "initial_failure": {
            "status": "preflight_failed",
            "warning": "action[1] install_qemu_arm_static step[0]: host copy source does not exist: qemu-arm-static",
            "last_adapter_attempt": "ROUND 4 bootstrap_nvram_admin_defaults chroot_exec ['usr/sbin/nvram','commit'] rc=-11 stderr='/dev/nvram: No such file or directory'",
        },
        "note": "You have a fresh rootfs. Fix the adapter until a submitted adapter reaches acceptance HTTP 200. Return exactly one JSON object per turn.",
    }


def main():
    from mango.dynamic.online_client import OnlineChatClient
    cfg = json.loads(Path("config.hybrid-deepseek.json").read_text(encoding="utf-8"))
    if os.environ.get("ANALYST_MODEL"):
        cfg["llm_model"] = os.environ["ANALYST_MODEL"]
    if "--compact" in sys.argv:
        import re
        transcript = json.loads((OUT / "transcript.json").read_text(encoding="utf-8"))
        events = transcript.get("events", [])
        subs = [e for e in events if e.get("tool") == "submit_adapter"]

        def compact_attempt(e):
            r = e.get("result", {})
            text = json.dumps(r, ensure_ascii=False)
            missing = sorted(set(re.findall(r"(/[A-Za-z0-9_./-]+): No such file or directory", text)))[:8]
            return {
                "attempt": r.get("attempt"), "status": r.get("status"),
                "failed_action": r.get("failed_action"), "warnings": r.get("warnings"),
                "acceptance": r.get("acceptance"), "last_history": r.get("last_history"),
                "missing_paths": missing, "tails": r.get("tails"),
            }

        prior = [compact_attempt(e) for e in subs[-3:]]
        last = subs[-1] if subs else None
        # derive generic next-step suggestions only from the recorded failure
        suggestions = []
        last_r = last.get("result", {}) if last else {}
        ltext = json.dumps(last_r, ensure_ascii=False)
        missing = sorted(set(re.findall(r"(/[A-Za-z0-9_./-]+): No such file or directory", ltext)))[:8]
        if missing:
            suggestions.append("Create these missing paths (empty files may be enough to diagnose): " + ", ".join(missing))
        if "RemoteDisconnected" in ltext:
            suggestions.append("The HTTP request crashed the daemon. Try another endpoint from www (e.g. index.asp) or a conventional login entry such as /login.cgi instead of /.")
        if "port timed out" in ltext:
            suggestions.append("wait_port timed out: pass a larger timeout (e.g. 40) or inspect the daemon with strace.")
        ctx = {
            "rootfs": ROOTFS, "service_script": "sbin/rc", "httpd": ROOTFS + "/usr/sbin/httpd",
            "current_best_adapter": last.get("adapter") if last else None,
            "recent_attempts": prior,
            "derived_suggestions_from_last_failure": suggestions,
            "note": "Context was compacted after " + str(len(events)) +
                    " turns. Continue from this state. Use shell/submit_adapter. "
                    "Prefer the derived suggestion that follows from the last failure.",
        }
        messages = [
            {"role": "system", "content": SYSTEM},
            {"role": "user", "content": json.dumps(ctx, ensure_ascii=False)},
        ]
        chat = OnlineChatClient(cfg, max_calls=MAX_CALLS,
                                max_total_tokens=MAX_TOKENS, ledger_path=LEDGER)
        start_turn = len(events)
        shells_since_submit = 0
        seen_commands = set()
    elif "--resume" in sys.argv:
        transcript = json.loads((OUT / "transcript.json").read_text(encoding="utf-8"))
        messages = transcript["messages"]
        transcript.setdefault("events", [])
        start_turn = len(transcript["events"])
        chat = OnlineChatClient(cfg, max_calls=MAX_CALLS,
                                max_total_tokens=MAX_TOKENS, ledger_path=LEDGER)
        messages.append({
            "role": "user",
            "content": (
                "Generic executor facts (not target-specific): wait_port accepts an "
                "optional timeout field in args, default is 10 seconds. strace is "
                "available and can show why a process exits. Continue and submit "
                "your next adapted adapter."
            ),
        })
        shells_since_submit = 0
        for e in reversed(transcript["events"]):
            if e.get("tool") == "submit_adapter":
                break
            if e.get("tool") == "shell":
                shells_since_submit += 1
    else:
        chat = OnlineChatClient(cfg, max_calls=MAX_CALLS,
                                max_total_tokens=MAX_TOKENS, ledger_path=LEDGER)
        messages = [
            {"role": "system", "content": SYSTEM},
            {"role": "user", "content": json.dumps(first_user(), ensure_ascii=False)},
        ]
        transcript = {"messages": messages, "events": []}
        shells_since_submit = 0
        start_turn = 0
    seen_commands = {e.get("command") for e in transcript["events"]
                     if e.get("tool") in ("shell", "shell_blocked")
                     and e.get("command")}
    for turn in range(start_turn, MAX_CALLS):
        try:
            text = chat(cfg, messages, max_tokens=6000, temperature=0.25)
        except Exception as exc:
            transcript["events"].append({"turn": turn, "error": str(exc)})
            if "truncated" in str(exc):
                messages.append({"role": "user", "content":
                                 "Your last reply was cut off (finish_reason=length). "
                                 "Reply again with one SHORTER JSON object; if it is "
                                 "submit_adapter, keep the full adapter but compact."})
                continue
            break
        messages.append({"role": "assistant", "content": text})
        transcript["messages"] = messages
        try:
            obj = json.loads(text)
        except Exception:
            starts = [i for i, ch in enumerate(text) if ch == "{"
                      and text.find("}", i) != -1]
            obj = None
            for i in starts:
                try:
                    obj = json.loads(text[i:])
                    break
                except Exception:
                    continue
        if not isinstance(obj, dict) or "tool" not in obj:
            messages.append({"role": "user", "content":
                             "Invalid reply. Return exactly one JSON object with tool=shell|submit_adapter."})
            transcript["events"].append({"turn": turn, "invalid_model_output": text[:1000]})
            continue
        tool = obj.get("tool")
        if tool == "shell":
            command = str(obj.get("command") or "")
            if command in seen_commands:
                messages.append({"role": "user", "content":
                                 "DUPLICATE COMMAND -- not executed. You already ran this exact "
                                 "command; its output is in the transcript. Do NOT repeat it. "
                                 "Use a different command or return submit_adapter now."})
                transcript["events"].append({"turn": turn, "tool": "shell_duplicate",
                                            "command": command})
                continue
            if shells_since_submit >= 4:
                messages.append({"role": "user", "content":
                                 "BLOCKED: you have spent too many shell calls without submitting. "
                                 "Return one submit_adapter JSON with your best full adapter now."})
                transcript["events"].append({"turn": turn, "tool": "shell_blocked",
                                            "command": command})
                continue
            seen_commands.add(command)
            res = run_shell(command)
            shells_since_submit += 1
            transcript["events"].append({"turn": turn, "tool": "shell",
                                        "command": obj.get("command"), "result": res})
            messages.append({"role": "user", "content":
                             "TOOL RESULT: " + json.dumps(res, ensure_ascii=False) +
                             (("\nYou have now spent %d shell calls without submitting; "
                               "submit your best adapter next." % shells_since_submit)
                              if shells_since_submit >= 3 else "")})
        elif tool == "submit_adapter" and isinstance(obj.get("adapter"), dict):
            adapter = obj["adapter"]
            shells_since_submit = 0
            res = submit_adapter(adapter)
            res["attempt"] = sum(1 for x in transcript["events"]
                                 if x.get("tool") == "submit_adapter") + 1
            transcript["events"].append({"turn": turn, "tool": "submit_adapter",
                                        "adapter": adapter, "result": res})
            messages.append({"role": "user", "content":
                             "TOOL RESULT: " + json.dumps(res, ensure_ascii=False)})
            if (res.get("acceptance") or {}).get("passed"):
                transcript["accepted_adapter"] = adapter
                transcript["accepted_turn"] = turn
                transcript["usage"] = chat.usage_summary()
                (OUT / "transcript.json").write_text(
                    json.dumps(transcript, ensure_ascii=False, indent=2), encoding="utf-8")
                print("ACCEPTED turn", turn, "usage", chat.total_tokens)
                return 0
        elif tool == "finish":
            transcript["events"].append({"turn": turn, "tool": "finish",
                                        "summary": obj.get("summary")})
            break
        else:
            messages.append({"role": "user", "content":
                             "Unknown/invalid tool. Use shell or submit_adapter."})
    transcript["usage"] = chat.usage_summary()
    (OUT / "transcript.json").write_text(
        json.dumps(transcript, ensure_ascii=False, indent=2), encoding="utf-8")
    print("NOT ACCEPTED; calls", chat.calls, "tokens", chat.total_tokens)
    return 1


if __name__ == "__main__":
    sys.exit(main())
