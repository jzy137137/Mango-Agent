"""Optional fwmap adapter plugin for firmware profile/discovery hints.

The plugin invokes the local hhd-yry/fwmap CLI as an external tool and returns
summaries only. Its output is firmware context, not vulnerability evidence.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def _find_source():
    candidates = []
    env = os.environ.get('FWMAP_SOURCE')
    if env:
        candidates.append(Path(env))
    # Prefer a git clone (updatable) over a downloaded snapshot.
    # mango-sync/plugins/fwmap/plugin.py -> chatgpt/ -> sibling fwmap/fwmap-*
    candidates.append(ROOT.parents[2] / 'fwmap' / 'fwmap-upstream')
    candidates.append(ROOT.parents[2] / 'fwmap' / 'fwmap-main')
    candidates.append(Path(r'D:\chatgpt\fwmap\fwmap-upstream'))
    candidates.append(Path(r'D:\chatgpt\fwmap\fwmap-main'))
    for item in candidates:
        if (item / 'fwmap' / '__main__.py').is_file():
            return item
    return None


def _find_ghidra(source):
    for var in ('FWMAP_GHIDRA', 'GHIDRA_HOME', 'GHIDRA_INSTALL_DIR'):
        value = os.environ.get(var)
        if value:
            return value
    candidates = []
    bases = [
        source / 'tools',
        ROOT.parents[2] / 'fwmap' / 'fwmap-main' / 'tools',
        ROOT.parents[2] / 'fwmap' / 'fwmap-upstream' / 'tools',
        Path(r'D:\chatgpt\fwmap\fwmap-main\tools'),
        Path(r'D:\chatgpt\fwmap\tools'),
    ]
    for base in bases:
        if base.is_dir():
            candidates.extend(sorted(base.glob('ghidra*')))
    for candidate in candidates:
        if ((candidate / 'support' / 'analyzeHeadless.bat').is_file()
                or (candidate / 'support' / 'analyzeHeadless').is_file()):
            return str(candidate)
    return None


def _run(args, timeout):
    source = _find_source()
    if source is None:
        return {'ok': False, 'summary': 'fwmap source not found (set FWMAP_SOURCE)'}
    command = [sys.executable, '-X', 'utf8', '-m', 'fwmap'] + list(args)
    env = dict(os.environ)
    env['PYTHONUTF8'] = '1'
    env['PYTHONIOENCODING'] = 'utf-8'
    # Ghidra-based fwmap commands need a JDK. Respect FWMAP_JAVA_HOME /
    # JAVA_HOME, otherwise discover the directory of the active java binary.
    java_home = env.get('FWMAP_JAVA_HOME') or env.get('JAVA_HOME')
    if not java_home:
        java = shutil.which('java')
        if java:
            parent = Path(java).resolve().parent
            if (parent / 'java.exe').is_file() or (parent / 'java').is_file():
                java_home = str(parent)
            elif (parent / 'bin' / 'java.exe').is_file() or (parent / 'bin' / 'java').is_file():
                java_home = str(parent)
    if java_home:
        env['FWMAP_JAVA_HOME'] = java_home
        env['JAVA_HOME'] = java_home
        env['PATH'] = java_home + os.pathsep + env.get('PATH', '')
    ghidra = _find_ghidra(source)
    if ghidra:
        env.setdefault('FWMAP_GHIDRA', ghidra)
        env.setdefault('GHIDRA_HOME', ghidra)
    previous = env.get('PYTHONPATH')
    env['PYTHONPATH'] = str(source) + (os.pathsep + previous if previous else '')
    try:
        proc = subprocess.run(command, cwd=str(source), env=env, capture_output=True,
                              text=True, encoding='utf-8', errors='replace', timeout=timeout)
    except subprocess.TimeoutExpired:
        return {'ok': False, 'summary': f'fwmap timed out after {timeout}s'}
    except OSError as exc:
        return {'ok': False, 'summary': f'could not start fwmap: {exc}'}
    if proc.returncode:
        tail = (proc.stderr or proc.stdout or '').strip().splitlines()[-3:]
        return {'ok': False, 'summary': 'fwmap failed: ' + ' / '.join(tail)[-500:]}
    return {'ok': True, 'stdout': proc.stdout, 'stderr': proc.stderr, 'source': str(source)}


def _doctor(_args):
    result = _run(['doctor'], timeout=60)
    if not result.get('ok'):
        if str(result.get('summary', '')).startswith('fwmap failed'):
            return {'ok': True, 'tool': 'doctor', 'environment_ok': False,
                    'summary': result.get('summary'), 'hint_only': True,
                    'provenance': 'fwmap'}
        return result
    lines = [line.strip() for line in (result.get('stdout') or '').splitlines() if line.strip()]
    return {'ok': True, 'tool': 'doctor', 'environment_ok': True,
            'summary': ' | '.join(lines[-6:])[:1000],
            'hint_only': True, 'provenance': 'fwmap'}


def _scan(args):
    rootfs = Path(str(args.get('rootfs') or '')).expanduser()
    if not rootfs.is_dir():
        return {'ok': False, 'summary': f'rootfs not found: {rootfs}'}
    with tempfile.TemporaryDirectory(prefix='fwmap-scan-') as temp:
        target = Path(temp) / 'scan.json'
        result = _run(['scan', str(rootfs), '--json', str(target), '--top', '5'], timeout=180)
        if not result.get('ok'):
            return result
        try:
            data = json.loads(target.read_text(encoding='utf-8-sig'))
        except (OSError, ValueError):
            return {'ok': False, 'summary': 'fwmap scan did not produce valid JSON'}
        targets = data.get('targets') or []
        top = []
        for row in sorted(targets, key=lambda item: int(item.get('score') or 0), reverse=True)[:5]:
            top.append({
                'path': row.get('path'), 'arch': row.get('arch'), 'role': row.get('role'),
                'score': row.get('score'), 'endpoints': (row.get('endpoints') or [])[:5],
                'dangerous': (row.get('dangerous') or [])[:6],
            })
        return {
            'ok': True, 'tool': 'scan', 'rootfs': str(rootfs),
            'files_seen': data.get('files_seen'), 'elf_count': data.get('elf_count'),
            'top_targets': top, 'hint_only': True, 'provenance': 'fwmap',
            'summary': f"files={data.get('files_seen')} elfs={data.get('elf_count')} "
                       f"top={top[0].get('path') if top else 'none'}",
        }


def _routes(args):
    binary = Path(str(args.get('binary') or '')).expanduser()
    if not binary.is_file():
        return {'ok': False, 'summary': f'binary not found: {binary}'}
    rootfs = str(args.get('rootfs') or '')
    with tempfile.TemporaryDirectory(prefix='fwmap-routes-') as temp:
        target = Path(temp) / 'routes.json'
        command = ['routes', str(binary), '--no-llm', '--json', str(target)]
        if rootfs:
            command += ['--rootfs', rootfs]
        result = _run(command, timeout=240)
        if not result.get('ok'):
            return result
        try:
            data = json.loads(target.read_text(encoding='utf-8-sig'))
        except (OSError, ValueError):
            return {'ok': False, 'summary': 'fwmap routes did not produce valid JSON'}
        routes = data.get('routes') or []
        mechanism = data.get('mechanism') or data.get('plan', {}).get('mechanism')
        return {
            'ok': True, 'tool': 'routes', 'binary': str(binary),
            'mechanism': mechanism, 'route_count': len(routes),
            'routes': routes[:8], 'hint_only': True, 'provenance': 'fwmap',
            'summary': f"mechanism={mechanism} routes={len(routes)}",
        }


def _check(args):
    rootfs = Path(str(args.get('rootfs') or '')).expanduser()
    if not rootfs.is_dir():
        return {'ok': False, 'summary': f'rootfs not found: {rootfs}'}
    result = _run(['check', str(rootfs)], timeout=90)
    if not result.get('ok'):
        return result
    lines = [line.strip() for line in (result.get('stdout') or '').splitlines() if line.strip()]
    return {'ok': True, 'tool': 'check', 'rootfs': str(rootfs),
            'summary': ' | '.join(lines[-8:])[:1200],
            'hint_only': True, 'provenance': 'fwmap'}


def _knowledge(_args):
    result = _run(['knowledge', '--json'], timeout=60)
    if not result.get('ok'):
        return result
    try:
        data = json.loads(result.get('stdout') or '{}')
    except ValueError:
        return {'ok': False, 'summary': 'fwmap knowledge did not produce valid JSON'}
    vendor_raw = data.get('vendors') or {}
    lesson_raw = data.get('lessons') or {}
    if isinstance(vendor_raw, dict):
        vendors = list(vendor_raw.values())
        vendor_names = list(vendor_raw.keys())[:10]
    else:
        vendors = list(vendor_raw)
        vendor_names = []
    lessons = list(lesson_raw.values()) if isinstance(lesson_raw, dict) else list(lesson_raw)
    if not vendor_names:
        for item in vendors[:10]:
            if isinstance(item, dict):
                vendor_names.append(item.get('vendor') or item.get('key'))
            else:
                vendor_names.append(str(item))
    return {'ok': True, 'tool': 'knowledge',
            'vendor_count': len(vendors), 'lesson_count': len(lessons),
            'vendor_names': vendor_names,
            'summary': f"vendors={len(vendors)} lessons={len(lessons)}",
            'hint_only': True, 'provenance': 'fwmap'}


def _json_summary(data):
    if isinstance(data, list):
        return {'list_count': len(data), 'head': data[:3]}
    if isinstance(data, dict):
        counts = {key: len(value) for key, value in data.items()
                  if isinstance(value, (list, dict))}
        scalars = {key: value for key, value in data.items()
                   if isinstance(value, (str, int, float, bool))}
        return {'keys': list(data)[:15], 'counts': counts, 'scalars': scalars}
    return {'type': type(data).__name__}


def _norm_addr(value):
    text = str(value or '').strip()
    if re.fullmatch(r'[0-9a-fA-F]{1,16}', text):
        return hex(int(text, 16))
    if text.lower().startswith('0x') and re.fullmatch(r'0x[0-9a-fA-F]+', text):
        return hex(int(text, 16))
    return text


def _m2_detail(data, limit=25):
    rows = []
    for item in (data.get('endpoints') or [])[:limit]:
        refs = []
        for ref in (item.get('refs') or [])[:5]:
            refs.append({'at': _norm_addr(ref.get('at')), 'function': ref.get('in')})
        first = (item.get('refs') or [{}])[0]
        rows.append({
            'uri': item.get('uri'),
            'handler': item.get('handler'),
            'handler_name': item.get('handler_name'),
            'address': _norm_addr(first.get('at')),
            'function': first.get('in'),
            'refs': refs,
            'strategy': item.get('strategy'),
            'confidence': item.get('confidence'),
        })
    return {
        'strategy': data.get('strategy'),
        'total_endpoints': len(data.get('endpoints') or []),
        'shown': len(rows),
        'endpoints': rows,
        'address_space': 'ghidra',
        'address_note': 'normalized to 0x; verify against IDA base/function start before local lookup',
    }


def _m3_detail(data, limit=20):
    rows = []
    for item in (data.get('candidates') or [])[:limit]:
        sources = []
        for source in (item.get('sources') or [])[:5]:
            sources.append({
                'api': source.get('api'), 'param': source.get('param'),
                'at': _norm_addr(source.get('at')), 'weak': source.get('weak'),
            })
        sinks = []
        for sink in (item.get('sinks') or [])[:5]:
            sinks.append({
                'api': sink.get('api'), 'category': sink.get('category'),
                'at': _norm_addr(sink.get('at')),
            })
        rows.append({
            'function': item.get('function'),
            'address': _norm_addr(item.get('address')),
            'source_count': len(item.get('sources') or []),
            'sink_count': len(item.get('sinks') or []),
            'sources': sources,
            'sinks': sinks,
        })
    return {
        'summary_counts': data.get('summary'),
        'total_candidates': len(data.get('candidates') or []),
        'shown': len(rows),
        'candidates': rows,
        'address_space': 'ghidra',
        'address_note': 'normalized to 0x; verify against IDA base/function start before local lookup',
    }


def _auth_detail(data, limit=25):
    rows = []
    for item in (data.get('endpoints') or [])[:limit]:
        first = (item.get('refs') or [{}])[0]
        auth = item.get('auth') or {}
        rows.append({
            'uri': item.get('uri'),
            'handler': item.get('handler'),
            'handler_name': item.get('handler_name'),
            'address': _norm_addr(first.get('at')),
            'function': first.get('in'),
            'strategy': item.get('strategy'),
            'confidence': item.get('confidence'),
            'auth': {'status': auth.get('status'), 'reason': auth.get('reason')},
        })
    return {
        'summary_counts': data.get('summary'),
        'total_endpoints': len(data.get('endpoints') or []),
        'shown': len(rows),
        'endpoints': rows,
        'address_space': 'ghidra',
        'address_note': 'normalized to 0x; verify against IDA base/function start before local lookup',
    }


def _ghidra_tool(args, tool):
    binary = Path(str(args.get('binary') or '')).expanduser()
    if not binary.is_file():
        return {'ok': False, 'summary': f'binary not found: {binary}'}
    with tempfile.TemporaryDirectory(prefix=f'fwmap-{tool}-') as temp:
        target = Path(temp) / f'{tool}.json'
        if tool == 'm2':
            command = ['m2', str(binary), '-o', str(target)]
        elif tool == 'm3':
            command = ['m3', str(binary), '-o', str(target)]
            if args.get('flow'):
                command.append('--flow')
            if args.get('induce'):
                command.append('--induce')
        else:
            command = ['auth', str(binary), '-o', str(target)]
        result = _run(command, timeout=240)
        if not result.get('ok'):
            return result
        try:
            data = json.loads(target.read_text(encoding='utf-8-sig'))
        except (OSError, ValueError):
            return {'ok': False, 'summary': f'fwmap {tool} did not produce valid JSON'}
        summary = _json_summary(data)
        if tool == 'm2':
            detail = _m2_detail(data)
            text = f"m2 endpoints={detail['total_endpoints']} shown={detail['shown']}"
            limits = ['endpoint detail limited to first 25; refs limited to first 5']
        elif tool == 'm3':
            detail = _m3_detail(data)
            text = f"m3 candidates={detail['total_candidates']} shown={detail['shown']}"
            limits = ['candidate detail limited to first 20; sources/sinks limited to first 5']
        else:
            detail = _auth_detail(data)
            text = f"auth endpoints={detail['total_endpoints']} shown={detail['shown']}"
            limits = ['endpoint detail limited to first 25']
        return {'ok': True, 'tool': tool, 'binary': str(binary),
                'summary': text, 'data': summary, 'result': detail,
                'counts': summary.get('counts') or data.get('summary') or {},
                'content_mode': 'detail', 'evidence_class': 'tool_reported',
                'environment': {'static': 'passed', 'dynamic': 'not_available'},
                'limits': limits, 'artifacts': {},
                'hint_only': True, 'provenance': 'fwmap'}


def _complete(args):
    """One-call static workflow: routes + m2 + m3 + auth, no autopilot/dynamic."""
    binary = Path(str(args.get('binary') or '')).expanduser()
    if not binary.is_file():
        return {'ok': False, 'summary': f'binary not found: {binary}'}
    rootfs = Path(str(args.get('rootfs') or '')).expanduser() if args.get('rootfs') else None
    components = {}
    errors = []
    limits = [
        'autopilot not used; only static routes/m2/m3/auth are aggregated',
        'dynamic verification not run: requires Linux/QEMU environment',
        'component detail is truncated by each detail tool limit',
    ]
    if rootfs and rootfs.is_dir():
        routes = _routes({'binary': str(binary), 'rootfs': str(rootfs)})
        components['routes'] = routes
        if not routes.get('ok'):
            errors.append({'component': 'routes', 'summary': routes.get('summary')})
    else:
        limits.append('rootfs not provided; routes were not run')
    for name in ('m2', 'm3', 'auth'):
        result = _ghidra_tool({'binary': str(binary)}, name)
        components[name] = result
        if not result.get('ok'):
            errors.append({'component': name, 'summary': result.get('summary')})
    static_ok = [name for name in ('m2', 'm3', 'auth')
                 if components.get(name, {}).get('ok')]
    if not static_ok:
        return {'ok': False, 'summary': 'fwmap complete static failed: no component succeeded',
                'errors': errors, 'components': components}
    m2 = components.get('m2') or {}
    m3 = components.get('m3') or {}
    auth = components.get('auth') or {}
    routes = components.get('routes') or {}
    m2_detail = m2.get('result') or {}
    m3_detail = m3.get('result') or {}
    auth_detail = auth.get('result') or {}
    counts = {
        'routes': routes.get('route_count'),
        'endpoints': m2_detail.get('total_endpoints'),
        'candidates': m3_detail.get('total_candidates'),
        'auth_total': auth_detail.get('total_endpoints'),
    }
    status = 'completed' if not errors else 'partial'
    summary = (
        f"fwmap static complete: status={status}, routes={counts['routes']}, "
        f"endpoints={counts['endpoints']}, candidates={counts['candidates']}, "
        f"auth={counts['auth_total']}; dynamic=not_run"
    )
    return {
        'ok': True,
        'tool': 'run',
        'status': status,
        'binary': str(binary),
        'summary': summary,
        'counts': counts,
        'result': {
            'routes': routes or None,
            'm2': m2 or None,
            'm3': m3 or None,
            'auth': auth or None,
        },
        'errors': errors,
        'environment': {'static': 'passed' if not errors else 'partial',
                        'dynamic': 'not_run'},
        'artifacts': {},
        'limits': limits,
        'content_mode': 'complete',
        'evidence_class': 'tool_reported',
        'hint_only': True,
        'provenance': 'fwmap',
    }


def _triage_findings(report):
    """Normalize fwmap's final report into kept/confirmed chain findings."""
    binaries = []
    findings = []
    all_rows = []
    for b in report.get('binaries') or []:
        chain_list = b.get('chain_list') or []
        rows = b.get('agent_rows') or []
        rows_by_function = {}
        for row in rows:
            chain = row.get('chain') or {}
            function = chain.get('function') or row.get('function')
            if function:
                rows_by_function.setdefault(function, []).append(row)
            judge = row.get('judge') or {}
            all_rows.append({
                'function': function,
                'sink': chain.get('sink'),
                'sink_category': chain.get('sink_category'),
                'judge_verdict': judge.get('verdict'),
                'judge_reason': str(judge.get('reason') or '')[:400],
                'samples': row.get('samples'),
                'agree': row.get('agree'),
            })
        kept = []
        demoted = []
        for chain in chain_list:
            function = chain.get('function')
            reviewed = (rows_by_function.get(function) or [{}])[0]
            judge = reviewed.get('judge') or {}
            rule_verdict = chain.get('verdict', 'keep')
            llm_verdict = judge.get('verdict')
            if llm_verdict == 'CONFIRMED':
                conclusion = 'confirmed'
            elif rule_verdict == 'keep' and not llm_verdict:
                conclusion = 'kept'
            elif rule_verdict == 'keep' and llm_verdict:
                conclusion = 'kept_llm_' + str(llm_verdict).lower()
            else:
                conclusion = str(rule_verdict)
            item = {
                'function': function,
                'address': _norm_addr(chain.get('address')),
                'source_api': chain.get('source_api'),
                'source_param': chain.get('source_param'),
                'sink': chain.get('sink'),
                'sink_category': chain.get('sink_category'),
                'confidence': chain.get('confidence'),
                'verdict': rule_verdict,
                'llm_verdict': llm_verdict,
                'conclusion': conclusion,
            }
            if judge.get('reason'):
                item['llm_reason'] = str(judge.get('reason'))[:400]
            if conclusion in ('confirmed', 'kept') or conclusion.startswith('kept_'):
                kept.append(item)
            else:
                demoted.append(item)
        findings.extend(kept)
        binaries.append({
            'path': b.get('path'),
            'role': b.get('role'),
            'arch': b.get('arch'),
            'size': b.get('size'),
            'm2_strategy': b.get('m2_strategy'),
            'endpoints': b.get('endpoints'),
            'chains': b.get('chains'),
            'sink_verified': b.get('sink_verified'),
            'auth_summary': b.get('auth_summary'),
            'novelty_summary': b.get('novelty_summary'),
            'pages': b.get('pages'),
            'error': b.get('error'),
            'agent_error': b.get('agent_error'),
            'reviewed': len(rows),
            'kept': len(kept),
            'demoted': len(demoted),
        })
    stats = dict(report.get('stats') or {})
    confirmed = sum(1 for item in findings if item['conclusion'] == 'confirmed')
    return {
        'stats': stats,
        'binaries': binaries,
        'findings': findings,
        'agent_rows': all_rows,
        'conclusions': {
            'kept': len(findings),
            'confirmed': confirmed,
            'chains': stats.get('chains'),
            'demoted': sum(1 for b in report.get('binaries') or []
                           for c in (b.get('chain_list') or [])
                           if c.get('verdict', 'keep') != 'keep'),
        },
    }


def _normalize_triage(report, outdir, options):
    normalized = _triage_findings(report)
    files = {
        'report_json': str(Path(outdir) / 'report.json'),
        'report_html': str(Path(outdir) / 'report.html'),
        'outdir': str(outdir),
    }
    stats = normalized['stats']
    counts = {
        'binaries': len(normalized['binaries']),
        'chains': stats.get('chains'),
        'kept': stats.get('kept'),
        'confirmed': stats.get('confirmed'),
        'known': stats.get('known'),
        'unprotected': stats.get('unprotected'),
        'exec': stats.get('exec'),
    }
    summary = stats.get('oneline') or (
        f"fwmap triage: binaries={counts['binaries']}, chains={counts['chains']}, "
        f"kept={counts['kept']}, confirmed={counts['confirmed']}")
    limits = [
        'fwmap triage conclusion is external_report; local IDA strict guard is not applied',
        'findings contain fwmap kept/confirmed chains; full chain_list is in report.json',
        'dynamic verification not run',
    ]
    if not options.get('llm'):
        limits.append('LLM review disabled (--no-llm)')
    if not options.get('verify'):
        limits.append('novelty/CVE verification disabled (--no-verify)')
    if options.get('binaries') is not None:
        limits.append(f"only top {options['binaries']} binaries analyzed")
    if options.get('limit') is not None:
        limits.append(f"M3 function limit set to {options['limit']}")
    return {
        'ok': True,
        'tool': 'triage',
        'status': 'completed' if not any(b.get('error') for b in normalized['binaries'])
                  else 'partial',
        'summary': summary,
        'counts': counts,
        'result': normalized,
        'artifacts': files,
        'environment': {'static': 'passed' if not any(b.get('error') for b in normalized['binaries'])
                        else 'partial', 'dynamic': 'not_run'},
        'limits': limits,
        'content_mode': 'complete',
        'evidence_class': 'external_report',
        'hint_only': False,
        'provenance': 'fwmap',
    }


def _triage(args):
    rootfs = Path(str(args.get('rootfs') or '')).expanduser()
    if not rootfs.is_dir():
        return {'ok': False, 'summary': f'rootfs not found: {rootfs}'}
    binaries = args.get('binaries')
    if binaries is not None and (type(binaries) is not int or binaries < 1):
        return {'ok': False, 'summary': 'binaries must be a positive integer'}
    limit = args.get('limit')
    if limit is not None and (type(limit) is not int or limit < 1):
        return {'ok': False, 'summary': 'limit must be a positive integer'}
    outdir = Path(os.environ.get('FWMAP_TRIAGE_OUT') or (
        ROOT.parents[1] / 'runs' / 'fwmap-triage' /
        f"{rootfs.name or 'rootfs'}-{time.strftime('%Y%m%d-%H%M%S')}"))
    outdir.mkdir(parents=True, exist_ok=True)
    command = ['triage', str(rootfs), '-o', str(outdir)]
    if binaries is not None:
        command += ['--binaries', str(binaries)]
    if limit is not None:
        command += ['--limit', str(limit)]
    if not args.get('llm'):
        command += ['--no-llm']
    if not args.get('verify'):
        command += ['--no-verify']
    for key, flag in (('top_chains', '--top-chains'), ('samples', '--samples'),
                      ('context', '--context')):
        if args.get(key) is not None:
            command += [flag, str(args[key])]
    if args.get('force'):
        command += ['--force']
    timeout = int(os.environ.get('FWMAP_TRIAGE_TIMEOUT', '3300'))
    run = _run(command, timeout=timeout)
    if not run.get('ok'):
        return {'ok': False, 'summary': run.get('summary') or 'fwmap triage failed',
                'artifacts': {'outdir': str(outdir)}}
    report_path = outdir / 'report.json'
    try:
        report = json.loads(report_path.read_text(encoding='utf-8'))
    except (OSError, ValueError) as exc:
        return {'ok': False, 'summary': f'fwmap triage report unreadable: {exc}',
                'artifacts': {'outdir': str(outdir)}}
    binaries_report = report.get('binaries') or []
    if not binaries_report or all(b.get('error') for b in binaries_report):
        errors = [b.get('error') for b in binaries_report] or ['no binaries analyzed']
        return {'ok': False, 'summary': 'fwmap triage failed: ' + ' / '.join(
                    str(item) for item in errors)[-500:],
                'artifacts': {'report_json': str(report_path), 'outdir': str(outdir)}}
    options = {'llm': bool(args.get('llm')), 'verify': bool(args.get('verify')),
               'binaries': binaries, 'limit': limit}
    return _normalize_triage(report, outdir, options)


def main():
    request = json.load(sys.stdin)
    arguments = request.get('arguments') or {}
    tool = request.get('tool')
    if tool == 'doctor':
        result = _doctor(arguments)
    elif tool == 'scan':
        result = _scan(arguments)
    elif tool == 'routes':
        result = _routes(arguments)
    elif tool == 'check':
        result = _check(arguments)
    elif tool == 'knowledge':
        result = _knowledge(arguments)
    elif tool in {'m2', 'm3', 'auth'}:
        result = _ghidra_tool(arguments, tool)
    elif tool == 'run':
        result = _complete(arguments)
    elif tool == 'triage':
        result = _triage(arguments)
    else:
        result = {'ok': False, 'summary': f'unknown tool: {tool}'}
    if isinstance(result, dict) and result.get('ok') and result.get('hint_only'):
        result.setdefault('content_mode', 'detail')
        result.setdefault('evidence_class', 'tool_reported')
        result.setdefault('environment', {'static': 'passed', 'dynamic': 'not_available'})
        result.setdefault('limits', [])
        result.setdefault('artifacts', {})
    print(json.dumps(result, ensure_ascii=False))


if __name__ == '__main__':
    main()
