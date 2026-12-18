"""Run only the bundled read-only Ghidra scripts in private projects."""
import os
from pathlib import Path
import shutil
import signal
import subprocess


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = Path(__file__).with_name('ghidra_scripts')
LAUNCHER = 'analyzeHeadless.bat' if os.name == 'nt' else 'analyzeHeadless'


def ghidra_home(override=None):
    explicit = override or os.environ.get('GHIDRA_HOME') or os.environ.get('FWMAP_GHIDRA')
    if explicit:
        candidates = [Path(explicit).expanduser()]
    else:
        candidates = [*sorted((ROOT / 'tools').glob('ghidra*'), reverse=True),
                      *sorted((ROOT.parent / 'fwmap' / 'fwmap-main' / 'tools').glob('ghidra*'), reverse=True)]
        if executable := shutil.which(LAUNCHER):
            candidates.append(Path(executable).resolve().parent.parent)
    for home in candidates:
        if (home / 'support' / LAUNCHER).is_file():
            return home.resolve()
    raise ValueError('找不到 Ghidra 无界面启动器，请设置 GHIDRA_HOME 或使用 --ghidra-home')


def stop_process(process):
    if process.poll() is not None:
        return
    if os.name == 'nt':
        try:
            subprocess.run(['taskkill.exe', '/T', '/F', '/PID', str(process.pid)],
                           capture_output=True, timeout=5, creationflags=subprocess.CREATE_NO_WINDOW)
        except (OSError, subprocess.TimeoutExpired):
            pass
        if process.poll() is None:
            process.kill()
    else:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


def collect(home, project, scratch, timeout, action, script, *arguments):
    env = os.environ.copy()
    if java := env.get('FWMAP_JAVA_HOME'):
        env['JAVA_HOME'] = java
    if os.name == 'nt':
        dirs = {'APPDATA': 'roaming', 'LOCALAPPDATA': 'local', 'USERPROFILE': 'home', 'TEMP': 'temp', 'TMP': 'temp'}
        # Precreate the runtime directory used by the Windows Java launcher.
        for name in ('ghidra', f'{env.get("USERNAME", "user")}-ghidra'):
            (scratch / 'temp' / name).mkdir(parents=True, exist_ok=True)
    else:
        dirs = {'XDG_CONFIG_HOME': 'config', 'XDG_CACHE_HOME': 'cache', 'TMPDIR': 'temp'}
    for key, child in dirs.items():
        path = scratch / child
        path.mkdir(parents=True, exist_ok=True)
        env[key] = str(path)

    command = [str(home / 'support' / LAUNCHER), str(project), 'Study', *action,
               '-scriptPath', str(SCRIPTS), '-postScript', script, *arguments]
    flags = getattr(subprocess, 'CREATE_NO_WINDOW', 0)
    with subprocess.Popen(command, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, encoding='utf-8', errors='replace', creationflags=flags,
                          start_new_session=os.name != 'nt') as process:
        try:
            output, _ = process.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            stop_process(process)
            output, _ = process.communicate()
            raise RuntimeError(f'Ghidra 超时（{timeout} 秒）\n{output[-1600:]}') from None
        except KeyboardInterrupt:
            stop_process(process)
            raise
        if process.returncode:
            raise RuntimeError(f'Ghidra 失败（退出码 {process.returncode}）\n{output[-1600:]}')
    return output
