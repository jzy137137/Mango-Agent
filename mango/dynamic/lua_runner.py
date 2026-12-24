"""Execute recorded Lua-function recipes against a Linux rootfs.

This adapter is deliberately narrower than the HTTP dynamic runner: it only
calls a Lua function through a recipe-provided expression, runs the firmware's
Lua interpreter inside a chroot, and verifies the recipe's marker file.  It is
the function-level layer that preceded the (still unproven) LN1400 JNAP HTTP
route.
"""
from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
import time
from pathlib import Path


def render_script(recipe, value):
    """Build a small Lua harness around the recipe's call expression."""
    request = recipe.get("request") or {}
    target = str(request.get("target") or "")
    if "{{value_lua}}" not in target:
        raise ValueError("Lua recipe target must contain {{value_lua}}")
    header = str(request.get("lua_header") or "")
    return ("print('START')\n" + header + "\n"
            "local __ok, __ret = pcall(function() return "
            + target.replace("{{value_lua}}", json.dumps(str(value))) + " end)\n"
            "print('CALL', __ok, tostring(__ret))\n")


def _marker_path(rootfs, recipe):
    evidence = recipe.get("evidence") or {}
    path = str(evidence.get("path") or "")
    if not path:
        return None
    return os.path.join(str(rootfs), path.lstrip("/"))


def run_lua_recipe(recipe, rootfs, *, cmd=None, timeout=30.0, run=True):
    """Run a Lua recipe; return a small evidence dict, never claim a non-run."""
    if not recipe:
        raise ValueError("Lua recipe is required")
    request = recipe.get("request") or {}
    if request.get("method") != "lua_call":
        raise ValueError("not a Lua-call recipe")
    rootfs = str(rootfs)
    if not os.path.isdir(rootfs):
        raise ValueError(f"rootfs 不存在：{rootfs}")
    value = str(cmd) if cmd else str(request.get("default_value") or "")
    if cmd and request.get("value_prefix"):
        value = str(request.get("value_prefix")) + value
    script = render_script(recipe, value)
    lua_in_root = str(request.get("lua_binary") or "/usr/bin/lua")
    temp = Path(rootfs) / "tmp" / "mango-lua-recipe.lua"
    temp.parent.mkdir(parents=True, exist_ok=True)
    temp.write_text(script, encoding="utf-8")
    marker = _marker_path(rootfs, recipe)
    if marker:
        try:
            os.remove(marker)
        except OSError:
            pass
    if not run:
        return {"status": "not-run", "script": str(temp),
                "marker": marker, "value": value}
    if not sys_linux():
        return {"status": "no-listener", "detail": "Lua chroot adapter requires Linux",
                "script": str(temp), "marker": marker, "value": value}
    if os.geteuid() == 0:
        argv = ["chroot", rootfs, lua_in_root, "/tmp/mango-lua-recipe.lua"]
        preexec = None
    else:
        if not shutil.which("unshare"):
            return {"status": "no-listener", "detail": "not root and unshare is unavailable",
                    "script": str(temp), "marker": marker, "value": value}
        argv = ["unshare", "-Urn", "chroot", rootfs,
                lua_in_root, "/tmp/mango-lua-recipe.lua"]
        preexec = None
    started = time.time()
    try:
        proc = subprocess.run(argv, capture_output=True, text=True,
                              timeout=float(timeout), preexec_fn=preexec)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"status": "no-listener", "detail": str(exc), "script": str(temp),
                "marker": marker, "value": value}
    marker_hit = bool(marker and os.path.isfile(marker))
    output = ((proc.stdout or "") + (proc.stderr or ""))[-2000:]
    return {"status": "exec-confirmed" if marker_hit else "no-crash",
            "returncode": proc.returncode, "output": output,
            "marker": marker, "marker_hit": marker_hit,
            "exit": proc.returncode, "signal": "", "resp": "", "resp_len": 0,
            "value": value, "elapsed": round(time.time() - started, 2)}


def sys_linux():
    return platform.system().lower() == "linux"
