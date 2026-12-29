import json, socket, subprocess, sys, time
from pathlib import Path
sys.path.insert(0, '/home/vboxuser/mango-agent')
from mango.dynamic import dynamic_runner, init_runtime

def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close(); return port

port = free_port()
proc = subprocess.Popen([sys.executable, "-u", "/tmp/identity_gate_server.py", str(port)])
try:
    deadline = time.time() + 5
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), 0.2):
                break
        except OSError:
            time.sleep(0.1)
    time.sleep(0.3)
    snap = init_runtime.scan_process_tree("/")
    listeners = [item for item in snap.get("listeners") or []
                 if int(item.get("port") or 0) == port and item.get("protocol") == "tcp"]
    owners = [owner for item in listeners for owner in (item.get("owners") or [])]
    paths = sorted({str(owner.get("target_binary") or "") for owner in owners if owner.get("target_binary")})
    if not paths:
        raise RuntimeError("no listener owner target_binary found for port %s" % port)
    expected = paths[0]
    direct = init_runtime.verify_listener_identity(
        "/", host="127.0.0.1", port=port, expected_binaries=[expected])
    wrong = init_runtime.verify_listener_identity(
        "/", host="127.0.0.1", port=port, expected_binaries=["/bin/false"])

    def verifier():
        return init_runtime.verify_listener_identity(
            "/", host="127.0.0.1", port=port, expected_binaries=[expected])

    runtime = {"label": "python-http-control", "prefix": [], "exe": sys.executable,
               "args": [], "cwd": "/"}
    session = dynamic_runner.ServiceSession(
        runtime, port=port, host="127.0.0.1", external_service=True,
        identity_verifier=verifier, identity_gate=True)
    assert session.start(), session.error
    request = {"method": "GET", "path": "/", "host": "127.0.0.1", "port": port,
               "headers": {"Host": "127.0.0.1:%s" % port, "Connection": "close"}}
    accepted = session.request(request, timeout=3.0)
    session.stop()

    def wrong_verifier():
        return init_runtime.verify_listener_identity(
            "/", host="127.0.0.1", port=port, expected_binaries=["/bin/false"])

    blocked_session = dynamic_runner.ServiceSession(
        runtime, port=port, host="127.0.0.1", external_service=True,
        identity_verifier=wrong_verifier, identity_gate=True)
    assert blocked_session.start(), blocked_session.error
    blocked = blocked_session.request(request, timeout=3.0)
    blocked_session.stop()

    summary = {
        "schema": "mango-identity-gate-real-smoke/1",
        "server_pid": proc.pid,
        "port": port,
        "expected_candidates": paths,
        "scan_summary": snap.get("summary"),
        "scan_listener_target_binaries": paths,
        "direct_verify": {"verified": direct.get("verified"),
                          "expected_binaries": direct.get("expected_binaries"),
                          "matched": len(direct.get("matched") or [])},
        "wrong_expected_verify": {"verified": wrong.get("verified"),
                                  "expected_binaries": wrong.get("expected_binaries")},
        "gate_request": {"status": accepted.get("status"),
                         "http_status": accepted.get("http_status"),
                         "service_identity": accepted.get("service_identity")},
        "gate_mismatch_request": {"status": blocked.get("status"),
                                  "detail": blocked.get("detail"),
                                  "service_identity": blocked.get("service_identity")},
    }
    Path("/tmp/identity-gate-real-summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=True, indent=2))
finally:
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
