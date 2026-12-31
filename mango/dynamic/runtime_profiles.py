"""Verified runtime precondition profiles for firmware families we have run.

These are engineering hints learned from successful manual probes.  They are
included in the staged briefing so the composer/repair model can build the
missing runtime preconditions instead of re-discovering them from zero.
"""
from __future__ import annotations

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
                {"src": "/home/vboxuser/ac15-rootfs/lib/libnvram_shim.so",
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
    try:
        from mango.dynamic.runtime_profile_learning import matching_learned_profiles
        for learned in matching_learned_profiles(root):
            if not any(p.get("id") == learned.get("id") for p in profiles):
                profiles.append(learned)
    except Exception:
        pass
    return profiles
