#!/bin/bash
set -u
R=${DIR816L_ROOTFS:-/home/vboxuser/cross-fw/dir816/fw206_b01/_DIR-816L_FIRMWARE_206b01.bin.extracted/squashfs-root}
for pid in $(ps -eo pid,args | awk '/mips-binfmt-P .*(sbin\/httpd|usr\/sbin\/xmldb|usr\/sbin\/servd)/ {print $1}'); do kill -9 "$pid" 2>/dev/null || true; done
ip link show br0 >/dev/null 2>&1 || ip link add br0 type dummy
ip addr add 192.168.0.1/24 dev br0 2>/dev/null || true
ip link set br0 up
mountpoint -q $R/proc || mount -t proc proc $R/proc 2>/dev/null || true
mountpoint -q $R/sys || mount --bind /sys $R/sys 2>/dev/null || true
cd $R || exit 1
# rcS is the long-lived parent of the test daemons.  A short timeout kills
# httpd in the middle of a slow dynamic run (the old 150s value did exactly
# that).  case_runner kills this process group after the case completes.
timeout 1800 chroot $R /bin/sh /etc/init.d/rcS > /tmp/dir816l_rcs_boot.log 2>&1
echo RC=$?
for i in $(seq 1 180); do
  if ss -ltn | grep -qE '192\.168\.0\.1(%br0)?:80 ' && ss -ltn | grep -qE '192\.168\.0\.1(%br0)?:49152 '; then echo PORTS_AT=$i; break; fi
  sleep 1
done
ss -ltn > /tmp/dir816l_listeners.txt 2>&1
ps -ww -eo pid,args | grep -E 'mips-binfmt-P|httpd|xmldb|servd' | grep -v grep | head -30 > /tmp/dir816l_processes.txt
