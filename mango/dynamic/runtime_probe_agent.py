"""RuntimeProbeAgent v0: derive runtime preconditions from failure evidence.

This is a deterministic first pass (no model call): it reads the init script
copy lines, the daemons an init script starts, strings in HTTP/daemon binaries,
LAN addresses visible in the rootfs, and asset/cache directories on the host.
The result is a runtime profile compatible with ``runtime_profiles``.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
from collections import Counter
from pathlib import Path


TEXT_SUFFIXES = {".txt", ".js", ".html", ".htm", ".asp", ".json", ".xml",
                 ".conf", ".cfg", ".sh", ".ini", ".css", ".md", ".lua"}


def _read(path, limit=250000) -> bytes:
    try:
        return Path(path).read_bytes()[:limit]
    except OSError:
        return b""


def _sha256(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _find_in_paths(root: Path, name: str):
    for d in ("bin", "sbin", "usr/bin", "usr/sbin", "usr/local/bin"):
        p = root / d / name
        if p.is_file() or p.is_symlink():
            return "/" + p.relative_to(root).as_posix()
    return None


def _copy_tree_hints(root: Path, text: str) -> list[dict]:
    steps = []
    for line in text.splitlines():
        m = re.match(r"\s*cp\s+(?:-\w+\s+)+(\S+)\s+(\S+)", line)
        if not m:
            continue
        src, dst = m.group(1), m.group(2)
        if "*" in src:
            src = src.rsplit("/*", 1)[0]
        rel = src.lstrip("/").rstrip("/")
        if not rel or not (root / rel).is_dir():
            continue
        if dst.rstrip("/").startswith("/dev"):
            continue  # device-layer copies are usually boot-time plumbing
        steps.append({"kind": "copy_tree",
                      "args": {"src": "/" + rel, "dst": dst.rstrip("/")}})
    # dedupe by (src,dst)
    out = []
    seen = set()
    for s in steps:
        k = (s["args"]["src"], s["args"]["dst"])
        if k not in seen:
            seen.add(k)
            out.append(s)
    return out


def _daemon_hints(root: Path, script_text: str, server_binary: bytes):
    """Find background daemons in rcS that the web server binary references."""
    result = []
    for line in script_text.splitlines():
        m = re.match(r"\s*([A-Za-z0-9_./-]+)\s*&\s*$", line)
        if not m:
            continue
        token = m.group(1)
        base = os.path.basename(token)
        path = _find_in_paths(root, base)
        if not path:
            continue
        ref = base.encode()
        if base not in server_binary.decode("latin-1", "ignore"):
            continue
        dbytes = _read(root / path.lstrip("/"))
        socket_path = None
        for sm in re.finditer(rb"/[A-Za-z0-9_./-]*(?:socket|sock)[A-Za-z0-9_./-]*", dbytes):
            candidate = sm.group(0).decode("ascii", "ignore")
            if len(candidate) <= 100:
                socket_path = candidate
                break
        result.append({"name": base, "path": path,
                       "socket_path": socket_path})
    return result


def _xmldb_hints(root: Path, trace_text: str, script_text: str) -> list[dict]:
    """D-Link's xmldbc is a client; xmldb daemon must already be running."""
    if "xmldbc" not in trace_text and "xmldbc" not in script_text:
        return []
    xmldb = _find_in_paths(root, "xmldb")
    if not xmldb:
        return []
    steps = [{"kind": "mkdir", "args": {"path": "/var/servd"}},
             {"kind": "mkdir", "args": {"path": "/var/run"}}]
    argv = [xmldb, "-d"]
    sign_file = root / "etc/config/image_sign"
    try:
        sign = sign_file.read_text(encoding="utf-8", errors="ignore").strip()
    except OSError:
        sign = ""
    if sign:
        argv += ["-n", sign]
    argv += ["-t"]
    steps.append({"kind": "start_process", "args": {"argv": argv}})
    steps.append({"kind": "wait_path",
                  "args": {"path": "/var/run/xmldb_sock", "timeout": 20}})
    return steps


def _all_init_text(root: Path) -> str:
    parts = []
    for d in ("etc/init.d", "etc/rcS.d", "etc/init0.d"):
        base = root / d
        if not base.is_dir():
            continue
        for p in sorted(base.iterdir()):
            if p.is_file() or p.is_symlink():
                parts.append(_read(p, 100000).decode("utf-8", "ignore"))
    return "\n".join(parts)


def _qemu_hints(root: Path, server_rel: str | None) -> list[dict]:
    """Pick the matching host qemu-<arch>-static from the server ELF header."""
    if not server_rel:
        return []
    if list(root.glob("qemu-*-static")):
        return []
    try:
        data = (root / server_rel).read_bytes()[:20]
    except OSError:
        return []
    if data[:4] != b"\x7fELF" or len(data) < 20:
        return []
    machine = int.from_bytes(data[18:20], "big" if data[5] == 2 else "little")
    arch = {183: "aarch64", 40: "arm", 62: "x86_64", 3: "i386",
            8: ("mips" if data[5] == 2 else "mipsel")}.get(machine)
    if not arch:
        return []
    host = Path("/usr/bin") / f"qemu-{arch}-static"
    if not host.is_file():
        return []
    return [{"kind": "copy_host_file",
             "args": {"src": str(host), "dst": f"/qemu-{arch}-static"}}]


def _csman_hints(root: Path, init_text: str, trace_text: str) -> list[dict]:
    """D-Link M32: csmanuds must expose /tmp/csman/s before httpd starts."""
    if "csmanuds" not in init_text and "csmanuds" not in trace_text:
        return []
    csman = _find_in_paths(root, "csmanuds")
    if not csman:
        return []
    return [
        {"kind": "mkdir", "args": {"path": "/var/run"}},
        {"kind": "mkdir", "args": {"path": "/tmp/usb"}},
        {"kind": "mkdir", "args": {"path": "/tmp/csman"}},
        {"kind": "write_text", "args": {"path": "/dev/mtd3", "text": ""}},
        {"kind": "start_process",
         "args": {"argv": [csman, "-p", "/var/run/csman.pid"]}},
        {"kind": "wait_path", "args": {"path": "/tmp/csman/s", "timeout": 20}},
    ]


M32_MODE_OFFSET = 0x22A80
M32_MODE_ORIGINAL = bytes.fromhex("600500d000d447f9")
ASUS_AC68U_HTTPD_SHA256 = "3bb17db1b44a1c75b2b4a9f564f68d78c87df7effab35531a8a32a33c85ff136"


def _m32_dhmapi_hints(root: Path, server_rel: str | None,
                      lan_ip: str | None) -> list[dict]:
    """D-Link M32: WirelessRouter mode patch + DHMAPI Login(request)."""
    if server_rel != "usr/bin/httpd":
        return []
    try:
        raw = (root / server_rel).read_bytes()
    except OSError:
        return []
    if (len(raw) < M32_MODE_OFFSET + len(M32_MODE_ORIGINAL)
            or raw[M32_MODE_OFFSET:M32_MODE_OFFSET + len(M32_MODE_ORIGINAL)]
            != M32_MODE_ORIGINAL):
        return []
    inner = ("<Login><Action>request</Action><Username>Admin</Username>"
             "<LoginPassword></LoginPassword><Captcha></Captcha></Login>")
    body = ('<?xml version="1.0" encoding="utf-8"?>'
            '<soap:Envelope xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" '
            'xmlns:xsd="http://www.w3.org/2001/XMLSchema" '
            'xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">'
            f"<soap:Body>{inner}</soap:Body></soap:Envelope>")
    return [
        {"kind": "patch_file",
         "args": {"path": "/usr/bin/httpd", "offset": M32_MODE_OFFSET,
                  "hex": "00088052c0035fd6"}},
        {"kind": "http_request",
         "args": {"method": "POST", "path": "/DHMAPI/", "port": 80,
                  "host": lan_ip or "127.0.0.1",
                  "headers": {"API-ACTION": "Login", "API-CONTENT": "null",
                              "Cookie": "uid=",
                              "Content-Type": "text/xml; charset=UTF-8",
                              "User-Agent": "Mozilla/5.0",
                              "X-Requested-With": "XMLHttpRequest"},
                  "body": body, "auth": None,
                  "dhmapi_without_login": "Login"}},
    ]


def _asus_ac68u_hints(root: Path, server_rel: str | None) -> list[dict]:
    """ASUS RT-AC68U: slow httpd needs runtime dirs/nvram/cert + /login.cgi."""
    if server_rel != "usr/sbin/httpd":
        return []
    try:
        if hashlib.sha256((root / server_rel).read_bytes()).hexdigest() != ASUS_AC68U_HTTPD_SHA256:
            return []
    except OSError:
        return []
    assets = Path(__file__).resolve().parent / "assets" / "asus_rt_ac68u"
    cert, key = assets / "cert.pem", assets / "key.pem"
    if not cert.is_file() or not key.is_file():
        return []
    return [
        {"kind": "mkdir", "args": {"path": "/var"}},
        {"kind": "mkdir", "args": {"path": "/var/run"}},
        {"kind": "write_text",
         "args": {"path": "/var/etc/nvram.conf",
                  "text": "http_username=admin\nhttp_passwd=admin\n"}},
        {"kind": "write_text", "args": {"path": "/dev/nvram", "text": ""}},
        {"kind": "copy_host_file",
         "args": {"src": str(cert), "dst": "/etc/cert.pem"}},
        {"kind": "copy_host_file",
         "args": {"src": str(key), "dst": "/etc/key.pem"}},
    ]


def _text_scan_vm(root: Path):
    """Find LAN IPs and bridge names in small config/web text files."""
    ip_counts = Counter()
    bridge_counts = Counter()
    candidates = []
    roots = [root / d for d in ("etc", "etc_ro", "etc.tmp", "webroot_ro",
                                "webroot", "web", "www") if (root / d).is_dir()]
    budget = 5000
    for base in roots:
        for dirpath, dirnames, filenames in os.walk(base):
            for fn in filenames:
                p = Path(dirpath) / fn
                if p.suffix.lower() not in TEXT_SUFFIXES:
                    continue
                try:
                    if p.stat().st_size > 250000:
                        continue
                except OSError:
                    continue
                data = _read(p)
                text = data.decode("utf-8", "ignore")
                for ip in re.findall(r"\b192\.168\.\d{1,3}\.\d{1,3}\b", text):
                    ip_counts[ip] += 1
                for br in re.findall(r"\bbr\d+\b", text):
                    bridge_counts[br] += 1
                if ip_counts or bridge_counts:
                    candidates.append(str(p.relative_to(root)))
                budget -= 1
                if budget <= 0:
                    break
            if budget <= 0:
                break
    return ip_counts, bridge_counts, candidates


def _find_asset(roots, name: str):
    for root in roots:
        root = Path(root)
        if not root.exists():
            continue
        if root.name == name and root.is_file():
            return root
        for dirpath, dirnames, filenames in os.walk(root):
            # Don't descend into rootfs trees while looking for helper assets.
            depth = len(Path(dirpath).relative_to(root).parts)
            if depth >= 4:
                dirnames[:] = []
            if name in filenames:
                return Path(dirpath) / name
    return None


def _donor_mtdblocks(root: Path, server_rel: str, asset_roots):
    """Find a rootfs containing the same server binary sha with real mtd data."""
    if not server_rel:
        return []
    target = root / server_rel.lstrip("/")
    try:
        target_sha = _sha256(target)
    except OSError:
        return []
    for asset_root in asset_roots:
        try:
            children = list(Path(asset_root).iterdir())
        except OSError:
            continue
        for child in children:
            for candidate in (child / "rootfs", child):
                f = candidate / server_rel.lstrip("/")
                try:
                    if not f.is_file() or _sha256(f) != target_sha:
                        continue
                except OSError:
                    continue
                data_dir = candidate / "dev"
                if not data_dir.is_dir():
                    continue
                assets = []
                for p in sorted(data_dir.glob("mtdblock*")):
                    if p.is_file():
                        assets.append({"src": str(p), "dst": "/dev/" + p.name})
                if assets:
                    return assets
    return []


def probe_runtime_profile(rootfs, briefing=None, trace=None, asset_roots=None):
    root = Path(rootfs)
    briefing = briefing or {}
    trace_text = json.dumps(trace or {}, ensure_ascii=False)
    service_script = briefing.get("service_script")
    script_text = ""
    if service_script:
        script_text += _read(root / service_script.lstrip("/")).decode(
            "utf-8", "ignore") + "\n"
    for rel in ("etc/profile", "etc/rc.sh"):
        if (root / rel).is_file():
            script_text += _read(root / rel).decode("utf-8", "ignore") + "\n"
    init_text = _all_init_text(root)

    evidence = []
    steps = []
    host_assets = []
    nvram_generation = None

    for st in _copy_tree_hints(root, script_text):
        if st not in steps:
            steps.append(st)
            evidence.append("init/profile cp hint: " + st["args"]["src"])

    # Server binary guess: webs/Boa is a strong independent signal.
    server_rel = None
    webs = root / "bin/webs"
    if webs.is_file() and b"Boa" in _read(webs, 2_000_000):
        server_rel = "bin/webs"
    else:
        for rel in ("bin/httpd", "sbin/httpd", "usr/sbin/httpd",
                    "usr/bin/httpd", "usr/local/sbin/httpd",
                    "usr/sbin/lighttpd", "usr/sbin/nginx"):
            if (root / rel).is_file():
                server_rel = rel
                break
    server_bytes = _read(root / server_rel, 2_000_000) if server_rel else b""
    qemu_steps = _qemu_hints(root, server_rel)
    if qemu_steps:
        evidence.append("ELF arch qemu hint: " + qemu_steps[0]["args"]["src"])

    daemons = _daemon_hints(root, script_text, server_bytes)
    if daemons:
        evidence.append("daemons referenced by server: " +
                        ", ".join(x["name"] for x in daemons))
    steps.extend(qemu_steps)
    xmldb_steps = _xmldb_hints(root, trace_text, script_text)
    if xmldb_steps:
        steps.extend(xmldb_steps)
        evidence.append("xmldbc requires the xmldb daemon (start xmldb + wait sock)")
    csman_steps = _csman_hints(root, init_text, trace_text)
    if csman_steps:
        steps.extend(csman_steps)
        evidence.append("httpd requires csmanuds daemon (start csmanuds + wait /tmp/csman/s)")
    # LAN address and interface discovery.
    ip_counts, bridge_counts, _ = _text_scan_vm(root)
    listen = re.search(r"Listening[^\n]*at address\s+(\d+\.\d+\.\d+\.\d+)",
                       trace_text, re.I)
    is_boa = server_rel == "bin/webs"
    lan_ip = listen.group(1) if listen else (
        ip_counts.most_common(1)[0][0] if ip_counts and not is_boa else None)
    iface = bridge_counts.most_common(1)[0][0] if bridge_counts else "br0"
    if lan_ip:
        if lan_ip.endswith((".0", ".255")):
            lan_ip = None
    if lan_ip:
        steps.append({"kind": "ensure_dummy_interface",
                      "args": {"name": iface, "cidr": lan_ip + "/24"}})
        evidence.append("LAN address evidence: " + lan_ip)
    m32_steps = _m32_dhmapi_hints(root, server_rel, lan_ip)
    m32_http = [s for s in m32_steps if s.get("kind") == "http_request"]
    for s in m32_steps:
        if s.get("kind") == "patch_file":
            steps.append(s)
    if m32_steps:
        evidence.append("M32 WirelessRouter mode patch + DHMAPI Login(request)")
    ac68u_steps = _asus_ac68u_hints(root, server_rel)
    if ac68u_steps:
        steps.extend(ac68u_steps)
        evidence.append("ASUS RT-AC68U runtime dirs/nvram/cert prerequisites")

    asus_shim = None
    if (server_rel == "usr/sbin/httpd"
            and (root / "lib/libwlcsm.so").is_file()):
        asus_shim = _find_asset(asset_roots or [], "libasusnvramshim.so")
        if asus_shim:
            steps.append({"kind": "copy_host_file",
                          "args": {"src": str(asus_shim),
                                   "dst": "/lib/libasusnvramshim.so"}})
            evidence.append("ASUS libwlcsm NVRAM shim: " + str(asus_shim))

    # cfmd/nvram runtime assets.  Only propose if the daemon is a real binary.
    dependency_audit_done = False

    def _audit_dependencies():
        nonlocal dependency_audit_done
        if dependency_audit_done:
            return
        dependency_audit_done = True
        targets = [str(d.get("path") or "") for d in daemons
                   if d.get("path")]
        if server_rel:
            targets.append("/" + str(server_rel).lstrip("/"))
        if not targets:
            return
        from mango.dynamic import elf_dependencies
        audit = elf_dependencies.audit_rootfs(root, targets)
        if not audit.get("inspected"):
            return
        existing_links = {
            str((step.get("args") or {}).get("link"))
            for step in steps
            if step.get("kind") == "symlink"
            and (step.get("args") or {}).get("link")
        }
        replay = [
            step for step in elf_dependencies.audit_replay_steps(audit)
            if str((step.get("args") or {}).get("link"))
            not in existing_links
        ]
        steps.extend(replay)
        unresolved = [
            str(item.get("name") or "")
            for item in audit.get("missing") or []
            if not item.get("alternatives")
        ]
        evidence.append(
            "ELF dependency audit: "
            f"{len(audit.get('inspected') or [])} nodes, "
            f"{len(audit.get('missing') or [])} missing, "
            f"{len(replay)} internal symlink replay steps"
            + (f"; unresolved: {','.join(unresolved[:8])}"
               if unresolved else ""))

    shim = None
    if daemons:
        shim_asset = _find_asset(asset_roots or [], "libnvram_shim.so")
        shim_in_rootfs = (root / "lib/libnvram_shim.so").is_file()
        shim = shim_asset or ("/lib/libnvram_shim.so"
                              if shim_in_rootfs else None)
        if shim_asset and not shim_in_rootfs:
            host_assets.append({"src": str(shim_asset),
                                "dst": "/lib/libnvram_shim.so"})
            steps.append({"kind": "copy_host_file",
                          "args": {"src": str(shim_asset),
                                   "dst": "/lib/libnvram_shim.so"}})
        nvram_in_rootfs = (root / "dev/nvram").is_file()
        if not nvram_in_rootfs:
            from mango.dynamic import nvram_defaults
            nvram_generation = nvram_defaults.generate_from_rootfs(root)
            if nvram_generation.get("status") == "generated":
                steps.append({
                    "kind": "write_nvram_defaults",
                    "args": {"path": "/dev/nvram"},
                })
                evidence.append(
                    "rootfs-generated NVRAM: "
                    f"{nvram_generation.get('keys')} keys from "
                    f"{','.join(nvram_generation.get('sources_used') or [])}; "
                    "synthetic MAC placeholders: "
                    f"{','.join(nvram_generation.get('synthetic_keys') or [])}")
            else:
                clean_nvram = (
                    _find_asset(asset_roots or [], "nvram-clean.bin")
                    or _find_asset(asset_roots or [], "nvram"))
                if clean_nvram:
                    host_assets.append({
                        "src": str(clean_nvram), "dst": "/dev/nvram"})
                    steps.append({
                        "kind": "copy_host_file",
                        "args": {"src": str(clean_nvram),
                                 "dst": "/dev/nvram"},
                    })
        _audit_dependencies()
        for d in daemons:
            env = {}
            if shim:
                env = {"QEMU_SET_ENV": "LD_PRELOAD=/lib/libnvram_shim.so"}
            steps.append({"kind": "start_process",
                          "args": {"argv": [d["path"]], **({"env": env} if env else {})}})
            if d.get("socket_path"):
                steps.append({"kind": "wait_path",
                              "args": {"path": d["socket_path"], "timeout": 20}})
        # If any daemon is likely, make the HTTP server use the same runtime env.
        if shim:
            for s in steps:
                if s.get("kind") == "start_process" and s["args"]["argv"] == [server_rel]:
                    s["args"]["env"] = {"QEMU_SET_ENV": "LD_PRELOAD=/lib/libnvram_shim.so"}
    _audit_dependencies()
    if server_rel and not any(
            s.get("kind") == "start_process" and
            s.get("args", {}).get("argv", [None])[0] == "/" + server_rel
            for s in steps):
        env = ({"QEMU_SET_ENV": "LD_PRELOAD=/lib/libnvram_shim.so"}
               if shim else {})
        steps.append({"kind": "start_process", "args": {"argv": ["/" + server_rel],
                                                         **({"env": env} if env else {})}})
    if asus_shim:
        for s in steps:
            if (s.get("kind") == "start_process"
                    and (s.get("args", {}).get("argv") or [None])[0]
                    == "/" + server_rel):
                s["args"].setdefault("env", {})[
                    "QEMU_SET_ENV"] = "LD_PRELOAD=/lib/libasusnvramshim.so"
    if server_rel:
        wait_args = {"port": 80,
                     **({"host": lan_ip} if lan_ip else {})}
        if ac68u_steps:
            wait_args["timeout"] = 40
        steps.append({"kind": "wait_port", "args": wait_args})
        if m32_http:
            steps.extend(m32_http)
        elif ac68u_steps:
            steps.append({"kind": "http_request",
                          "args": {"method": "GET", "path": "/login.cgi", "port": 80,
                                   **({"host": lan_ip} if lan_ip else {})}})
        else:
            main_html = any((root / rel).is_file() for rel in (
                "webroot_ro/main.html", "webroot/main.html",
                "www/main.html", "htdocs/main.html"))
            http_path = "/main.html" if main_html else "/"
            steps.append({"kind": "http_request",
                          "args": {"method": "GET", "path": http_path, "port": 80,
                                   **({"host": lan_ip} if lan_ip else {})}})

    # Hardware flash state supplied by a compatible donor rootfs.
    if server_rel:
        mtd_assets = _donor_mtdblocks(root, server_rel, asset_roots or [])
        if mtd_assets:
            for a in mtd_assets:
                host_assets.append(a)
                steps.append({"kind": "copy_host_file",
                              "args": {"src": a["src"], "dst": a["dst"]}})
            evidence.append("mtdblock hardware data donor: " +
                            str(Path(mtd_assets[0]["src"]).parent.parent))

    if not steps:
        return {"status": "no_profile", "evidence": evidence}

    signature = set()
    for s in steps:
        a = s.get("args") or {}
        v = a.get("src") if s["kind"] in ("copy_tree", "copy_file") else None
        if v is None and s["kind"] == "start_process":
            v = (a.get("argv") or [None])[0]
        if isinstance(v, str) and v.startswith("/"):
            rel = v.lstrip("/")
            if (root / rel).exists() or (root / rel).is_symlink():
                signature.add(rel)
    signature.update(x for x in (server_rel,) if x)
    signature = sorted(signature)
    if not signature:
        return {"status": "no_profile", "evidence": evidence}
    notes = list(evidence)
    if is_boa:
        notes.append(
            "Use /bin/webs (Boa) as the web server, not the busybox "
            "/usr/sbin/httpd; copy_tree etc.tmp -> etc and restore mtdblock data first.")
    if daemons:
        notes.append(
            "Start these daemons before the HTTP server: " +
            ", ".join(d["name"] for d in daemons) +
            "; use QEMU_SET_ENV=LD_PRELOAD=/lib/libnvram_shim.so when the shim exists.")
    if qemu_steps:
        notes.append("Copy the matching host qemu static into the rootfs: " +
                     qemu_steps[0]["args"]["src"] + " -> " +
                     qemu_steps[0]["args"]["dst"] + ".")
    if xmldb_steps:
        notes.append(
            "Start xmldb (daemon) and wait /var/run/xmldb_sock before running "
            "xmldbc -P; xmldbc is a client and returns 255 without xmldb.")
    if csman_steps:
        notes.append(
            "Start csmanuds -p /var/run/csman.pid and wait /tmp/csman/s before "
            "starting httpd; touch /dev/mtd3 and mkdir /tmp/usb first.")
    if m32_http:
        notes.append(
            "M32 requires the httpd WirelessRouter mode patch at 0x22A80; "
            "use POST /DHMAPI/ Login(request) with dhmapi_without_login=Login.")
    if asus_shim:
        notes.append(
            "ASUS libwlcsm/libnvram has no defaults in chroot; copy "
            "/lib/libasusnvramshim.so and start httpd with "
            "QEMU_SET_ENV=LD_PRELOAD=/lib/libasusnvramshim.so.")
    if ac68u_steps:
        notes.append(
            "ASUS RT-AC68U starts slowly (~20s): create /var/run, "
            "var/etc/nvram.conf, empty /dev/nvram, copy cert/key, wait 40s, "
            "then GET /login.cgi (GET / still crashes without full nvram).")
    if nvram_generation and nvram_generation.get("status") == "generated":
        notes.append(
            "NVRAM /dev/nvram is generated from rootfs defaults ("
            + ",".join(nvram_generation.get("sources_used") or [])
            + "); deterministic synthetic MAC placeholders: "
            + ",".join(nvram_generation.get("synthetic_keys") or [])
            + ". No host NVRAM data is copied.")
    if lan_ip and not is_boa:
        notes.append(f"HTTP server listens on {lan_ip}; wait_port/http_request need host={lan_ip}.")
    profile = {
        "id": "probe-" + hashlib.sha1("\n".join(signature).encode()).hexdigest()[:10],
        "source": "runtime_probe_agent_v0",
        "signature": signature,
        "match_threshold": 0.8,
        "required_steps": [
            json.dumps(s, ensure_ascii=False) if s.get("kind") in
            ("ensure_dummy_interface", "wait_path", "http_request") else
            _step_text(s)
            for s in steps
        ],
        "host_assets": host_assets,
        "probe_steps": steps,
        "notes": notes,
    }
    return {"status": "profile_proposed", "profile": profile,
            "evidence": evidence}


def _step_text(step: dict) -> str:
    k = step["kind"]
    a = step.get("args") or {}
    if k == "copy_tree":
        return f"copy_tree {a.get('src')} -> {a.get('dst')}"
    if k == "copy_host_file":
        return f"copy_host_file {a.get('src')} -> {a.get('dst')}"
    if k == "write_text":
        text = str(a.get("text") or "")
        return f"write_text {a.get('path')} ({len(text)} chars)"
    if k == "write_nvram_defaults":
        return f"write_nvram_defaults {a.get('path', '/dev/nvram')}"
    if k == "start_process":
        env = " env=" + json.dumps(a["env"]) if a.get("env") else ""
        return "start_process " + " ".join(a.get("argv") or []) + env
    if k == "wait_port":
        return (f"wait_port host={a.get('host', '127.0.0.1')} "
                f"port={a.get('port')}")
    return json.dumps(step, ensure_ascii=False)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--rootfs", required=True)
    p.add_argument("--staged", default="")
    p.add_argument("--trace", default="")
    p.add_argument("--asset-root", action="append", default=[])
    p.add_argument("--result", default="")
    args = p.parse_args(argv)
    briefing = {}
    if args.staged:
        st = json.loads(Path(args.staged).read_text(encoding="utf-8"))
        briefing = st.get("briefing", st)
        if st.get("service_script"):
            briefing["service_script"] = st["service_script"]
    trace = (json.loads(Path(args.trace).read_text(encoding="utf-8"))
             if args.trace else None)
    out = probe_runtime_profile(args.rootfs, briefing, trace,
                                [Path(x) for x in args.asset_root])
    text = json.dumps(out, ensure_ascii=False, indent=2)
    if args.result:
        Path(args.result).write_text(text, encoding="utf-8")
    print(text)
    return 0 if out.get("status") == "profile_proposed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
