"""Verified runtime precondition profiles for firmware families we have run.

These are engineering hints learned from successful manual probes.  They are
included in the staged briefing so the composer/repair model can build the
missing runtime preconditions instead of re-discovering them from zero.
"""
from __future__ import annotations

import re
from pathlib import Path


def detect_runtime_profiles(root) -> list[dict]:
    root = Path(root)
    profiles = []
    if ((root / "bin/cfmd").is_file()
            and (root / "etc_ro/init.d/rcS").is_file()
            and (root / "webroot_ro/nvram_default.cfg").is_file()):
        profiles.append({
            "id": "tenda_cfmd_nvram",
            "evidence": ["bin/cfmd", "etc_ro/init.d/rcS", "webroot_ro"],
            "host_assets": [
                {"src": "/home/vboxuser/ac15-shim-assets/libnvram_shim.so",
                 "dst": "/lib/libnvram_shim.so"},
                {"src": "/home/vboxuser/ab-parity/nvram-clean.bin",
                 "dst": "/dev/nvram"},
            ],
            "required_steps": [
                "copy_tree /etc_ro -> /etc",
                "copy_tree /webroot_ro -> /webroot",
                "ensure_dummy_interface br0 192.168.0.1/24",
                "start_process /bin/cfmd with env QEMU_SET_ENV=LD_PRELOAD=/lib/libnvram_shim.so",
                "wait_path /var/cfm_socket timeout 20",
                "start_process /bin/httpd with env QEMU_SET_ENV=LD_PRELOAD=/lib/libnvram_shim.so",
                "wait_port host=192.168.0.1 port=80",
                "http_request host=192.168.0.1 path=/main.html; the first 302 sets password cookie and a later request returns 200",
            ],
            "notes": [
                "httpd listens on 192.168.0.1, not 127.0.0.1.",
                "QEMU_SET_ENV carries LD_PRELOAD into the guest; do not set host LD_PRELOAD.",
            ],
        })
    if ((root / "bin/webs").is_file()
            and (root / "etc.tmp/init.d/rcS").is_file()):
        profiles.append({
            "id": "edimax_boa_webs",
            "evidence": ["bin/webs", "etc.tmp/init.d/rcS", "web/index1.asp"],
            "host_assets": [
                {"src": "/home/vboxuser/cross-fw/edimax/rootfs/dev/mtdblock0",
                 "dst": "/dev/mtdblock0"},
                {"src": "/home/vboxuser/cross-fw/edimax/rootfs/dev/mtdblock3",
                 "dst": "/dev/mtdblock3"},
                {"src": "/home/vboxuser/cross-fw/edimax/rootfs/dev/mtdblock6",
                 "dst": "/dev/mtdblock6"},
                {"src": "/home/vboxuser/cross-fw/edimax/rootfs/dev/mtdblock7",
                 "dst": "/dev/mtdblock7"},
            ],
            "required_steps": [
                "mkdir /var /var/etc /var/run /tmp first (Boa returns 403 without them)",
                "copy_tree /etc.tmp -> /etc",
                "copy the mtdblock host assets over /dev/mtdblock0/3/6/7",
                "start_process /bin/webs",
                "wait_port 80",
                "http_request GET /",
            ],
            "notes": [
                "Use /bin/webs (Boa 0.94), not busybox /usr/sbin/httpd.",
                "Without /var, /var/etc, /var/run, /tmp runtime dirs Boa responds 403.",
                "copy_host_file replaces a special file by unlinking it first.",
            ],
        })
    if ((root / "usr/sbin/httpd").is_file()
            and (root / "sbin/rc").is_file()
            and (root / "usr/lib/libnvram.so").is_file()
            and (root / "wrt54g-linux").is_dir()):
        profiles.append({
            "id": "tew818_httpd_nvram",
            "evidence": ["usr/sbin/httpd", "sbin/rc", "usr/lib/libnvram.so",
                         "wrt54g-linux"],
            "host_assets": [
                {"src": "/home/vboxuser/tew818-run-rootfs/lib/libnvram_shim.so",
                 "dst": "/lib/libnvram_shim.so"},
                {"src": "/home/vboxuser/tew818-run-rootfs/usr/lib/libnvram.so",
                 "dst": "/usr/lib/libnvram.so"},
                {"src": "/home/vboxuser/tew818-run-rootfs/etc/nvram_defaults.txt",
                 "dst": "/etc/nvram_defaults.txt"},
            ],
            "required_steps": [
                "ensure_dummy_interface br0 192.168.10.1/24",
                "copy the NVRAM shim assets into /lib, /usr/lib and /etc",
                "start_process /usr/sbin/httpd with env QEMU_SET_ENV=LD_PRELOAD=/lib/libnvram_shim.so",
                "wait_port host=192.168.10.1 port=80",
                "http_request host=192.168.10.1 path=/login.cgi?langSelection=en auth=admin:admin",
                "http_request host=192.168.10.1 path=/lan.asp auth=admin:admin",
            ],
            "notes": [
                "Run /usr/sbin/httpd directly; /sbin/rc requires a start/stop argument and configures NVRAM/network.",
                "TEW818 httpd listens on the dummy LAN address 192.168.10.1, not loopback.",
                "The NVRAM shim is loaded through QEMU_SET_ENV=LD_PRELOAD=/lib/libnvram_shim.so.",
            ],
        })
    if ((root / "usr/sbin/jnap").is_file()
            and (root / "usr/sbin/lighttpd").is_file()
            and (root / "usr/local/lib/lua/5.1/setup.lua").is_file()
            and (root / "lib/libhdk.so").is_file()):
        model_name = ""
        try:
            defaults = (root / "etc/system_defaults").read_text(
                encoding="utf-8", errors="replace")
            match = re.search(r"^@device_model_name=(\S+)", defaults, re.M)
            if match:
                model_name = match.group(1).strip()
        except OSError:
            pass
        port = 8086 if model_name == "MX6200" else 8085
        separate_mx6200_seed = model_name == "MX6200"
        mx6200_seed_steps = (
            ["chroot_exec /sbin/syscfg set admin_auth_failed_limit 5"]
            if separate_mx6200_seed else [])
        mx6200_sysevent_steps = (
            ["chroot_exec /sbin/sysevent set jnap_auth_failed_attempts 0"]
            if separate_mx6200_seed else [])
        mx6200_wait_sysevent_steps = (
            ["wait_path /tmp/var/run/syseventd.pid timeout=10"]
            if separate_mx6200_seed else [])
        unlock_lua = (
            "local c=require('libsysctxlua'); local sc=c.new(); "
            "pcall(function() sc:writelock() end); "
            "pcall(function() sc:set_admin_account_locked(false) end); "
            "pcall(function() sc:set_admin_auth_failed_attempts(0) end); "
            "pcall(function() sc:set_admin_auth_delay_expiration(0) end); "
            "pcall(function() sc:commit() end); pcall(function() sc:readlock() end); "
            "print(sc:is_admin_account_locked(), sc:isvalidauth('admin','admin'))")
        profiles.append({
            "id": "linksys_jnap_lighttpd",
            "evidence": ["usr/sbin/jnap", "usr/sbin/lighttpd",
                         "usr/local/lib/lua/5.1/setup.lua", "lib/libhdk.so"],
            "host_assets": [
                {"src": "/usr/bin/qemu-arm-static", "dst": "/qemu-arm-static"},
            ],
            "required_steps": [
                "copy_host_file /usr/bin/qemu-arm-static -> /qemu-arm-static",
                "mkdir /usr/sbin/tr069; symlink_glob /lib/libjnap_*.so -> /usr/sbin/tr069",
                "mkdir /tmp/var/run /tmp/var/log /tmp/var/tmp /tmp/var/etc "
                "/tmp/var/config/ipa /tmp/ipa",
                f"write_text /tmp/linksys_min.conf: server.modules = ( \"mod_cgi\", "
                "\"mod_setenv\" ); server.document-root=/www; "
                f"server.port={port}; server.bind=127.0.0.1; "
                "index-file.names = ( \"index.cgi\", \"index.html\" ); "
                "cgi.assign = ( \".cgi\" => \"\" ); "
                "setenv.add-environment = ( \"JNAP_CGI_MODULES_PATH\" => "
                "\"/JNAP/modules/lan\", \"LD_LIBRARY_PATH\" => \"/usr/sbin/tr069\" )",
                "chroot_exec /sbin/syscfg_create -f /etc/system_defaults",
                "chroot_exec /sbin/syscfg set http_admin_user admin",
                "chroot_exec /sbin/syscfg set http_admin_password <hash from "
                "/etc/system_defaults>",
                *mx6200_seed_steps,
                "write_text /tmp/linksys_unlock.lua with content: " + unlock_lua,
                "chroot_exec /usr/bin/lua /tmp/linksys_unlock.lua to clear admin "
                "lock/failed attempts and commit",
                "start_process /sbin/syseventd",
                *mx6200_wait_sysevent_steps,
                *mx6200_sysevent_steps,
                "start_process /usr/sbin/lighttpd -D -f /tmp/linksys_min.conf "
                "with env LD_LIBRARY_PATH=/usr/sbin/tr069",
                f"wait_port host=127.0.0.1 port={port}",
                f"http_request POST /JNAP/ host=127.0.0.1 port={port} "
                "X-JNAP-ACTION=http://linksys.com/jnap/core/CheckAdminPassword3 "
                'body={"adminPassword":"admin"}',
            ],
            "notes": [
                "Do not start service_httpd.sh; run lighttpd -D -f <minimal config> "
                "on loopback instead.",
                f"Use port {port} for {model_name or 'this Linksys model'} "
                "(MBE7000 8085, MX6200 8086).",
                "JNAP admin auth uses admin:admin with both Authorization and "
                "X-JNAP-Authorization headers.",
                "MBE7000 needs no extra auth seed. MX6200 requires "
                "syscfg admin_auth_failed_limit=5 and, after syseventd starts, "
                "sysevent jnap_auth_failed_attempts=0; without these the original "
                "jnap auth precheck rejects admin:admin.",
                "After starting syseventd, wait for /tmp/var/run/syseventd.pid "
                "before running sysevent set; an immediate set can fail with rc=246.",
                "Always write /tmp/linksys_unlock.lua before executing it; clear the "
                "admin lock via libsysctxlua + commit.",
                "Do not use cgi.assign '/JNAP/' => ''; /JNAP/ must execute "
                "/www/JNAP/index.cgi and return JNAP JSON (isPasswordValid/result OK), "
                "not the ELF binary bytes. Use cgi.assign = ( '.cgi' => '' ) and "
                "index-file.names = ( 'index.cgi', 'index.html' ).",
                "/JNAP/ maps to /www/JNAP/index.cgi -> /usr/sbin/jnap; "
                "service_httpd.sh and port 80 are not the minimal runtime.",
            ],
            "model": model_name,
            "port": port,
        })
    if ((root / "usr/bin/httpd").is_file()
            and (root / "usr/sbin/csmanuds").is_file()
            and (root / "boot/www.tgz").is_file()):
        profiles.append({
            "id": "dlink_m60_aarch64_csman",
            "evidence": ["usr/bin/httpd", "usr/sbin/csmanuds", "boot/www.tgz"],
            "host_assets": [
                {"src": "/usr/bin/qemu-aarch64-static", "dst": "/qemu-aarch64-static"},
            ],
            "required_steps": [
                "copy_host_file /usr/bin/qemu-aarch64-static -> /qemu-aarch64-static",
                "mkdir /run /tmp/www3 /tmp/csman /tmp/usb",
                "chroot_exec /bin/sh -c 'tar -xzf /boot/www.tgz -C /tmp/www3 && "
                "cp /tmp/www3/reset.dat /tmp/www3/pre4.dat /tmp/www3/pre7.dat /tmp/csman/'",
                "chroot_exec /bin/sh -c 'rm -f /tmp/csman/s /tmp/csman/socket_type "
                "/var/run/csman.pid'",
                "ensure_dummy_interface br0 192.168.0.1/24",
                "start_process /usr/sbin/csmanuds -p /var/run/csman.pid",
                "wait_path /tmp/csman/s timeout=10",
                "start_process /usr/bin/httpd",
                "wait_port host=192.168.0.1 port=80",
                "http_request GET / host=192.168.0.1 port=80",
            ],
            "notes": [
                "M60 requires stock /boot/www.tgz webroot extraction to /tmp/www3 and "
                "reset.dat/pre4.dat/pre7.dat copied into /tmp/csman before starting csmanuds.",
                "Start csmanuds before httpd and use host 192.168.0.1; csmanuds may log a "
                "missing /dev/mtd2 but still creates /tmp/csman/s.",
                "Run httpd under AArch64 qemu in chroot; IDA64 is required for static Study.",
                "/flupl/restore requires a uid cookie; the stock-state DHMAPI Login challenge "
                "returns a 24-char cookie and is handled by the probe pre_requests, not the adapter.",
                "The shell cwd after the stock webroot restore is /tmp/www3; marker checks should "
                "use paths under /tmp/www3.",
            ],
        })
    try:
        from mango.dynamic.runtime_profile_learning import matching_learned_profiles
        for learned in matching_learned_profiles(root):
            if not any(p.get("id") == learned.get("id") for p in profiles):
                profiles.append(learned)
    except Exception:
        pass
    return profiles
