"""Launch the ASUS fresh pipeline on the VM through a reverse HTTP tunnel.

The API key is decrypted from the Windows DPAPI store and written only to the
SSH process stdin; it is not placed in argv, files, logs, or stdout.
"""
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from mango.core.credentials import load_key


ROOT = Path(__file__).resolve().parents[3]
EVIDENCE = Path(__file__).resolve().parent
SSH = "vboxuser@192.168.56.101"
ASKPASS = ROOT / "runs" / "dir816l-2.06-analysis" / "askpass.exe"
KNOWN_HOSTS = ROOT / "runs" / "dir816l-2.06-analysis" / "known_hosts.txt"
LOG = EVIDENCE / "run.log"

key = load_key("MANGO_AGENT_API_KEY")
if not key:
    raise SystemExit("API key unavailable")
env = dict(os.environ)
env.update({
    "SSH_ASKPASS": str(ASKPASS),
    "SSH_ASKPASS_REQUIRE": "force",
    "DISPLAY": "localhost:0",
})
command = [
    "ssh", "-T", "-o", "ConnectTimeout=8",
    "-o", "StrictHostKeyChecking=no",
    "-o", f"UserKnownHostsFile={KNOWN_HOSTS}",
    "-R", "7897:127.0.0.1:7897", SSH,
    "bash /tmp/run_asus_fresh_pipeline_remote.sh",
]
with LOG.open("wb") as stream:
    proc = subprocess.Popen(
        command, stdin=subprocess.PIPE, stdout=stream,
        stderr=subprocess.STDOUT, env=env)
    proc.stdin.write((key + "\n").encode("utf-8"))
    proc.stdin.close()
    raise SystemExit(proc.wait())
