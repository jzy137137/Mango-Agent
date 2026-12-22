"""Build and verify a self-contained offline/satellite bundle on D:.

The bundle combines:
  app/          selected Mango Agent code, plugins, docs, benchmarks, configs
  local-model/  llama.cpp runtime + Qwen2.5-7B/3B GGUF + start scripts (hardlinks)
  sandbox/      firmware-auditor + fwsift + binwalk + wheels (hardlinks)
  fwmap/        fwmap-main + Ghidra/JDK payload (hardlinks)
  data/         offline NVD sqlite database (hardlink)
  MANIFEST.json + README

All large payloads are hardlinked on the same D: volume (no extra disk copy).
Use --verify-only to check an existing bundle.

Usage:
  python tools/offline_bundle.py --out D:\\chatgpt\\mango-agent\\offline-bundle
  python tools/offline_bundle.py --out D:\\chatgpt\\mango-agent\\offline-bundle --verify-only
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import stat
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MODEL = Path(r'D:\chatgpt\mango-agent\local-model')
DEFAULT_SANDBOX = Path(r'D:\chatgpt\tool-sandbox')
DEFAULT_FWMAP = Path(r'D:\chatgpt\fwmap\fwmap-main')
DEFAULT_CVE = Path(r'D:\chatgpt\mango-agent\data\nvd.sqlite3')
DEFAULT_OUT = Path(r'D:\chatgpt\mango-agent\offline-bundle')


def sha256(path, limit=None):
    h = hashlib.sha256()
    with open(path, 'rb') as stream:
        for chunk in iter(lambda: stream.read(8 * 1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def link_or_copy(src, dst):
    dst.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.link(src, dst)
        mode = 'hardlink'
    except OSError:
        shutil.copy2(src, dst)
        mode = 'copy'
    return mode


def copy_file(src, dst):
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)


def copy_tree(src, dst, link=False, skip_dirs=('__pycache__', '.git')):
    files = 0
    size = 0
    if not src.is_dir():
        return files, size
    for base, dirs, names in os.walk(src):
        dirs[:] = [d for d in dirs if d not in skip_dirs]
        for name in names:
            if name.endswith(('.pyc', '.pyo')):
                continue
            source = Path(base) / name
            relative = source.relative_to(src)
            target = dst / relative
            if link:
                link_or_copy(source, target)
            else:
                copy_file(source, target)
            files += 1
            size += source.stat().st_size
    return files, size


def tree_stats(path):
    files = 0
    size = 0
    if not path.exists():
        return files, size
    for base, dirs, names in os.walk(path):
        dirs[:] = [d for d in dirs if d != '__pycache__']
        for name in names:
            if name.endswith('.pyc'):
                continue
            files += 1
            size += (Path(base) / name).stat().st_size
    return files, size


def remove_tree(path):
    """shutil.rmtree that also clears read-only attributes (hardlinked caches)."""
    def _handle(func, name, _exc):
        try:
            os.chmod(name, stat.S_IWRITE)
            func(name)
        except OSError:
            pass
    if path.exists():
        shutil.rmtree(path, onerror=_handle)


def build(args):
    out = Path(args.out).resolve()
    repo = ROOT.resolve()
    model = Path(args.model_dir).resolve()
    sandbox = Path(args.sandbox_root).resolve()
    fwmap = Path(args.fwmap_root).resolve()
    cve = Path(args.cve_db).resolve()
    if out == repo or out.parent == out or len(out.parts) < 3:
        raise ValueError('refusing unsafe output directory: ' + str(out))
    if out.exists():
        if not args.overwrite:
            raise ValueError('output already exists (use --overwrite): ' + str(out))
        remove_tree(out)
    out.mkdir(parents=True)

    copied = {}

    # 1) Application code (small, real copies so configs/scripts can be edited).
    app = out / 'app'
    app.mkdir()
    for pyfile in sorted(repo.glob('*.py')):
        if pyfile.name.startswith('test_'):
            continue
        copy_file(pyfile, app / pyfile.name)
    for directory in ('agent_layer', 'plugins', 'tools', 'recipes'):
        source = repo / directory
        if source.is_dir():
            copy_tree(source, app / directory)
    for directory, pattern in (('data', '*.json'),):
        for item in sorted((repo / directory).glob(pattern)):
            copy_file(item, app / directory / item.name)
    selected_docs = [
        '2026-12-22-卫星离线本地模型计划.md',
        '2026-12-22-工具检索联网升级.md',
        '2026-12-22-toolsearch与tool-discover简要说明.md',
        '2026-12-22-toolsearch与tool-discover简要说明.docx',
    ]
    for name in selected_docs:
        src = repo / 'docs' / name
        if src.is_file():
            copy_file(src, app / 'docs' / name)
    for pattern in ('local-model-*.json', 'ida-pack-*.json', 'tool-search-bench-20261222.json',
                    'tool-search-second-pass-20261222.json', 'tool-search-validation-20261222.json',
                    'tool-search-onboarding-*.json'):
        for src in sorted((repo / 'bench').glob(pattern)):
            copy_file(src, app / 'bench' / src.name)
    copy_file(repo / 'config.satellite.example.json', app / 'config.satellite.json')
    # Evidence-pack config with an absolute path inside this bundle.
    pack_files = sorted((app / 'bench').glob('ida-pack-*.json'))
    if pack_files:
        cfg = json.loads((repo / 'config.satellite.example.json').read_text(encoding='utf-8'))
        cfg['ida_backend'] = 'evidence_pack'
        cfg['ida_pack_path'] = str(pack_files[0])
        (app / 'config.satellite-ida-pack.json').write_text(
            json.dumps(cfg, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')

    # 2) Large payloads: hardlink on the same volume (no physical copy).
    model_dst = out / 'local-model'
    copied['local-model'] = copy_tree(model, model_dst, link=True)
    if sandbox.is_dir():
        copied['sandbox'] = copy_tree(sandbox, out / 'sandbox', link=True)
    if fwmap.is_dir():
        copied['fwmap'] = copy_tree(fwmap, out / 'fwmap', link=True)
    if cve.is_file():
        (out / 'data').mkdir(exist_ok=True)
        link_or_copy(cve, out / 'data' / 'nvd.sqlite3')
        copied['data/nvd.sqlite3'] = (1, cve.stat().st_size)

    # Rewrite absolute sandbox paths in bundle copies so the bundle uses its own
    # sandbox directory. (fwmap already searches bundle/fwmap automatically.)
    rewritten = []
    for plugin_file in sorted((app / 'plugins').glob('*/plugin.py')):
        text = plugin_file.read_text(encoding='utf-8')
        source_literal = r'D:\\chatgpt\\tool-sandbox'
        if source_literal in text:
            replacement = str(out / 'sandbox').replace('\\', '\\\\')
            plugin_file.write_text(text.replace(source_literal, replacement), encoding='utf-8')
            rewritten.append(str(plugin_file.relative_to(out)))

    readme = '''# Mango Agent 卫星/离线包

本目录由 `tools/offline_bundle.py` 生成。大文件（模型、llama.cpp、沙箱、fwmap、NVD）
使用同盘硬链接，复制到其他磁盘/机器时需要真实复制并重新校验。

## 启动本地模型
```powershell
powershell -ExecutionPolicy Bypass -File .\\local-model\\scripts\\start-local-model.ps1
# 3B: -Model 3b -Port 18081
```
默认只监听 127.0.0.1:18080，无 API key；首次加载 7B 约 15 秒。

## 验证本地模型
```powershell
$env:LOCAL_MODEL_KEY = ""
python -X utf8 .\\app\\agent.py --config .\\app\\config.satellite.json test-model
```

## 离线确定性工具发现（完全不需要模型）
```powershell
python -X utf8 .\\app\\agent.py --config .\\app\\config.satellite.json --offline tool-discover `
  "对 D:\\chatgpt\\ac15-reference\\squashfs-root 做固件 rootfs 静态安全审计并给出工具推荐" `
  --no-model --tools plugin.toolsearch.search,plugin.firmware-auditor.scan
```

## 本地模型工具发现（offline）
```powershell
python -X utf8 .\\app\\agent.py --config .\\app\\config.satellite.json tool-discover `
  "先用 plugin.toolsearch.search（online=false）检索固件 rootfs 审计工具，再对 D:\\chatgpt\\ac15-reference\\squashfs-root 做只读扫描，最后给出 tool_recommendations" `
  --tools plugin.toolsearch.search,plugin.firmware-auditor.scan
```

## 预计算 IDA 证据包（无 IDA、无网络）
```powershell
python -X utf8 .\\app\\agent.py --config .\\app\\config.satellite-ida-pack.json `
  --offline explore D:\\chatgpt\\cross-fw\\tenda-ac18\\httpd --focus general --mode api `
  --seed 0x53014 --max-rounds 2 --max-tools 5 --tools "decompile,decompiler_info,def_use,callers,callees,xrefs,function_by_name,function_at,functions,string_page,strings" `
  --task "离线证据包演示：证据不足就 finish insufficient_evidence"
```

## 安全边界
- `offline_mode=true`：模型仅允许 loopback；toolsearch online/fetch/cards 抓页被拒绝
- 所有插件/网页/模型结果只是 hint，不是漏洞确认；strict guard 仍由程序执行
- 本包不含 `secrets/`、`config.json`、`runs/`；NVD 数据库只在存在时打包
- 如移动目录：插件里已改写为旧 bundle 的 sandbox 路径，需重新运行本脚本或重新 onboard
'''
    (out / 'README.md').write_text(readme, encoding='utf-8')

    # 3) Manifest: hash small installed files; record large trees by count/size.
    small = {}
    for path in sorted(out.rglob('*')):
        if not path.is_file():
            continue
        rel = path.relative_to(out).as_posix()
        top = rel.split('/', 1)[0]
        if top in ('local-model', 'sandbox', 'fwmap') or rel == 'data/nvd.sqlite3' or rel == 'MANIFEST.json':
            continue
        small[rel] = {'size': path.stat().st_size, 'sha256': sha256(path)}
    model_manifest = None
    if (out / 'local-model' / 'MANIFEST.json').is_file():
        model_manifest = json.loads((out / 'local-model' / 'MANIFEST.json').read_text(encoding='utf-8'))
    manifest = {
        'schema': 'mango-offline-bundle/1',
        'created_at': time.strftime('%Y-%m-%dT%H:%M:%S%z'),
        'bundle_root': str(out),
        'source_repo': str(repo),
        'source_model_root': str(model),
        'sources': {'sandbox': str(sandbox), 'fwmap': str(fwmap), 'cve_db': str(cve)},
        'large_trees': {name: {'files': count, 'bytes': size, 'mode': 'hardlink'}
                        for name, (count, size) in copied.items()
                        if name in ('local-model', 'sandbox', 'fwmap')},
        'data': {'nvd.sqlite3': {'bytes': (out / 'data' / 'nvd.sqlite3').stat().st_size}}
                 if (out / 'data' / 'nvd.sqlite3').is_file() else {},
        'models': model_manifest.get('models') if model_manifest else [],
        'small_files': small,
        'rewritten_sandbox_paths': rewritten,
        'notes': ['large payloads hardlinked on same D: volume',
                  'small files copied and sha256 verified',
                  'plugins sandbox paths rewritten to this bundle sandbox; moving the bundle requires rebuild/re-onboard'],
    }
    (out / 'MANIFEST.json').write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + '\n',
                                       encoding='utf-8')
    total = sum(item['size'] for item in small.values())
    print(json.dumps({'built': str(out), 'small_files': len(small),
                      'small_bytes': total, 'large_trees': manifest['large_trees'],
                      'nvd': manifest['data'], 'rewritten': len(rewritten)}, ensure_ascii=False))


def verify(args):
    out = Path(args.out).resolve()
    manifest_path = out / 'MANIFEST.json'
    if not manifest_path.is_file():
        raise SystemExit('missing MANIFEST.json in ' + str(out))
    manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
    errors = []
    checked = 0
    for rel, info in manifest.get('small_files', {}).items():
        path = out / rel
        if not path.is_file():
            errors.append('missing file: ' + rel)
            continue
        if path.stat().st_size != info['size']:
            errors.append('size mismatch: ' + rel)
            continue
        if sha256(path) != info['sha256']:
            errors.append('sha256 mismatch: ' + rel)
            continue
        checked += 1
    for rel, info in (manifest.get('data') or {}).items():
        path = out / 'data' / rel
        if not path.is_file() or path.stat().st_size != info['bytes']:
            errors.append('missing/size mismatch: data/' + rel)
    for name, info in manifest.get('large_trees', {}).items():
        count, size = tree_stats(out / name)
        if count != info['files'] or size != info['bytes']:
            errors.append(f'tree mismatch: {name} ({count}/{size} != {info["files"]}/{info["bytes"]})')
    for model in manifest.get('models', []):
        for item in model.get('files', []):
            path = out / 'local-model' / 'models' / model['id'] / item['name']
            if not path.is_file() or path.stat().st_size != item['size']:
                errors.append('model missing/size mismatch: ' + item['name'])
    required = [out / 'app' / 'agent.py', out / 'local-model' / 'llama.cpp' / 'llama-server.exe',
                out / 'local-model' / 'scripts' / 'start-local-model.ps1',
                out / 'app' / 'config.satellite.json']
    for path in required:
        if not path.is_file():
            errors.append('missing required: ' + str(path))
    if errors:
        print(json.dumps({'ok': False, 'checked': checked, 'errors': errors}, ensure_ascii=False))
        raise SystemExit(1)
    print(json.dumps({'ok': True, 'checked': checked,
                      'large_trees': manifest.get('large_trees'),
                      'models': len(manifest.get('models', [])),
                      'nvd': bool(manifest.get('data'))}, ensure_ascii=False))


def main():
    parser = argparse.ArgumentParser(description='Build/verify Mango offline bundle on D:')
    parser.add_argument('--out', default=str(DEFAULT_OUT))
    parser.add_argument('--model-dir', default=str(DEFAULT_MODEL))
    parser.add_argument('--sandbox-root', default=str(DEFAULT_SANDBOX))
    parser.add_argument('--fwmap-root', default=str(DEFAULT_FWMAP))
    parser.add_argument('--cve-db', default=str(DEFAULT_CVE))
    parser.add_argument('--overwrite', action='store_true')
    parser.add_argument('--verify-only', action='store_true')
    args = parser.parse_args()
    if args.verify_only:
        verify(args)
    else:
        build(args)


if __name__ == '__main__':
    main()
