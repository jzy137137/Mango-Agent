"""Host driver: formal DeepSeekAnalyst module + remote VM attempt/shell callbacks."""
import argparse
import base64
import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(r"D:\chatgpt\mango-agent")
TARGET = "vboxuser@192.168.56.101"
KNOWN = str(ROOT / "runs" / "dir816l-2.06-analysis" / "known_hosts.txt")
REMOTE = "/home/vboxuser/mango-agent"
PASSWORD = "jzy137137"

TARGETS = {
    "dir825": {
        "rootfs": "/home/vboxuser/cross-fw/dir825-heldout/rootfs",
        "adapter": "runs/runtime-agent-smoke/dir825_compose1.json",
    },
    "dir816l": {
        "rootfs": "/home/vboxuser/cross-fw/dir816l-heldout/rootfs",
        "adapter": "runs/runtime-agent-smoke/dir816l_compose1.json",
    },
    "tenda_ac18": {
        "rootfs": "/home/vboxuser/cross-fw/tenda-ac18-blind/rootfs",
        "adapter": "runs/runtime-agent-smoke/tenda_blindfix_compose1.json",
    },
    "ac68u": {
        "rootfs": "/home/vboxuser/cross-fw/asus-rt-ac68u-heldout/rootfs",
        "adapter": "runs/runtime-agent-smoke/ac68u_adapter1b.json",
    },
    "edimax": {
        "rootfs": "/home/vboxuser/cross-fw/edimax-blind/rootfs",
        "adapter": "runs/runtime-agent-smoke/edimax_blindfix_compose1.json",
    },
    "dir615": {
        "rootfs": "/home/vboxuser/cross-fw/dir615-heldout/rootfs",
        "adapter": "runs/runtime-agent-smoke/deepseek_dir615_draft2.json",
    },
}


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


def reset_rootfs(rootfs: str):
    script = f"""
set -e
echo {PASSWORD} | sudo -S -p '' pkill -f 'qemu-.*-static' 2>/dev/null || true
sleep 1
echo {PASSWORD} | sudo -S -p '' rm -rf '{rootfs}'
echo {PASSWORD} | sudo -S -p '' cp -a '{rootfs}.snapshot' '{rootfs}'
echo {PASSWORD} | sudo -S -p '' chmod -R a+rX '{rootfs}'
echo RESET_OK
"""
    rc, out, err = ssh(script, timeout=180)
    if "RESET_OK" not in out:
        raise RuntimeError("reset failed: " + (out + err)[-500:])
    return out


def make_shell_fn(tag: str):
    def shell(command: str):
        inner = "cd " + REMOTE + "\n" + command + "\n"
        b64 = base64.b64encode(inner.encode("utf-8")).decode("ascii")
        path = f"/tmp/ds_analyst_cmd_{tag}.sh"
        wrapper = (
            f"echo {b64} | base64 -d > {path}\n"
            f"echo {PASSWORD} | sudo -S -p '' timeout 70 bash {path}\n"
        )
        try:
            rc, out, err = ssh(wrapper, timeout=90)
        except subprocess.TimeoutExpired:
            return {"exit_code": 124, "stdout": "", "stderr": "ssh command timed out (90s)"}
        text = out + (("\n[stderr]\n" + err) if err else "")
        if len(text) > 7000:
            text = text[:3000] + "\n...[truncated]...\n" + text[-3000:]
        return {"exit_code": rc, "stdout": text}
    return shell


def make_attempt_fn(tag: str, outdir: Path, rootfs: str):
    remote_adapter = f"/tmp/ds_analyst_{tag}_adapter.json"
    remote_result = f"/tmp/ds_analyst_{tag}_result.json"

    def attempt(adapter: dict):
        local = outdir / "current_adapter.json"
        local.write_text(json.dumps(adapter, ensure_ascii=False, indent=2), encoding="utf-8")
        scp(local, remote_adapter)
        script = f"""
cd {REMOTE}
echo {PASSWORD} | sudo -S -p '' env PYTHONPATH={REMOTE} timeout 300 python3 -m mango.dynamic.adapter_executor --rootfs {rootfs} --adapter {remote_adapter} --snapshot --allow-host-source /home/vboxuser --result {remote_result} > /tmp/ds_analyst_{tag}.log 2>&1
echo RC=$?
"""
        try:
            ssh(script, timeout=360)
            _, raw, _ = ssh(f"cat {remote_result}", timeout=60)
            d = json.loads(raw)
            return d
        except Exception as exc:
            return {"status": "remote_error", "raw": f"{type(exc).__name__}: {exc}"[:1000]}
    return attempt


def load_adapter(path: str):
    d = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    return d.get("adapter") if isinstance(d, dict) and "adapter" in d else d


def main(argv=None):
    from mango.dynamic.deepseek_analyst import DeepSeekAnalyst
    from mango.dynamic.online_client import OnlineChatClient

    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True, choices=sorted(TARGETS))
    ap.add_argument("--max-rounds", type=int, default=20)
    ap.add_argument("--max-total-tokens", type=int, default=200000)
    ap.add_argument("--temperature", type=float, default=0.25)
    ap.add_argument("--no-reset", action="store_true")
    ap.add_argument("--compact-chars", type=int, default=0)
    ap.add_argument("--outdir", default="")
    args = ap.parse_args(argv)
    spec = TARGETS[args.target]
    outdir = (Path(args.outdir) if args.outdir
              else ROOT / "runs" / "deepseek-analyst-crossfw" / args.target)
    outdir.mkdir(parents=True, exist_ok=True)
    adapter = load_adapter(spec["adapter"])
    (outdir / "initial_adapter.json").write_text(
        json.dumps(adapter, ensure_ascii=False, indent=2), encoding="utf-8")
    if not args.no_reset:
        print(reset_rootfs(spec["rootfs"]), flush=True)
    cfg = json.loads((ROOT / "config.hybrid-deepseek.json").read_text(encoding="utf-8"))
    ledger = outdir / "ledger.json"
    chat = OnlineChatClient(cfg, max_calls=args.max_rounds,
                            max_total_tokens=args.max_total_tokens,
                            ledger_path=str(ledger))
    analyst = DeepSeekAnalyst(
        spec["rootfs"], cfg, adapter, chat,
        attempt_fn=make_attempt_fn(args.target, outdir, spec["rootfs"]),
        shell_fn=make_shell_fn(args.target),
        max_rounds=args.max_rounds,
        max_tokens=3500,
        temperature=args.temperature,
        compact_chars=args.compact_chars,
    )
    started = time.time()
    result = analyst.run()
    result["target"] = args.target
    result["rootfs"] = spec["rootfs"]
    result["initial_adapter"] = adapter
    result["elapsed_s"] = round(time.time() - started, 1)
    (outdir / "result.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({
        "target": args.target,
        "status": result.get("status"),
        "turns": result.get("turns"),
        "usage": result.get("usage"),
        "elapsed_s": result.get("elapsed_s"),
    }, ensure_ascii=False), flush=True)
    return 0 if result.get("status") == "accepted" else 1


if __name__ == "__main__":
    raise SystemExit(main())
