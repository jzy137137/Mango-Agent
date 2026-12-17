"""Run Agent static evaluation arms from a manifest and summarize results.

Arms:
  local: local fine-grained tools with a seed function
  loop:  complete tool first, then local follow-up (tool allowlist includes both)

The runner does not judge correctness; it records status, target findings,
tool calls, elapsed time, evidence classes and whether complete was called.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

LABELS = {'cmdi': '命令注入', 'overflow': '缓冲区溢出'}


def loop_tool_allowlist():
    """Complete prelude + the same local toolset as a normal local run."""
    import agent
    return ['plugin.fwmap.run'] + sorted(set(agent.TOOLS) | set(agent.LOCAL_TOOLS))


def _run_dir_from(stdout):
    matches = re.findall(r'Run directory:\s*(.+)', stdout or '')
    return matches[-1].strip() if matches else None


def _normalize_address(value):
    text = str(value or '').strip().lower()
    if text.startswith('0x'):
        try:
            return hex(int(text, 16))
        except ValueError:
            return text
    return text


def _state_summary(state, case):
    evidence = [item for item in (state.get('evidence') or []) if isinstance(item, dict)]
    tools = [str(item.get('tool')) for item in evidence]
    classes = Counter(str(item.get('evidence_class') or '') for item in evidence)
    target = _normalize_address(case['address'])
    handler = _normalize_address(case.get('handler_address'))
    findings = [item for item in ((state.get('review') or {}).get('findings') or [])
                if isinstance(item, dict)]
    target_findings = [item for item in findings
                       if _normalize_address(item.get('address')) == target]
    supported_addresses = [_normalize_address(item.get('address')) for item in findings
                           if item.get('status') == 'supported']
    review_status = (state.get('review') or {}).get('status')
    summary_text = str((state.get('review') or {}).get('summary') or '')
    # AC20 truth includes helper-level CVE functions; strict guard reports the
    # handler. Count attribution when the supported finding is the truth's
    # handler, or when a supported summary names the target helper.
    attributed = (
        any(_normalize_address(item.get('address')) == target for item in findings
            if item.get('status') == 'supported')
        or (handler and handler in supported_addresses)
        or (review_status == 'supported' and str(case.get('name') or '').lower()
            in summary_text.lower())
    )
    return {
        'status': state.get('status'),
        'review': (state.get('review') or {}).get('status'),
        'rounds': state.get('round'),
        'tool_calls': state.get('tool_calls'),
        'elapsed_seconds': (state.get('metrics') or {}).get('elapsed_seconds'),
        'tools': tools,
        'plugin_tools': [tool for tool in tools if tool.startswith('plugin.')],
        'complete_called': 'plugin.fwmap.run' in tools,
        'evidence_classes': dict(sorted(classes.items())),
        'findings': [(item.get('address'), item.get('status')) for item in findings],
        'target_findings': [(item.get('address'), item.get('status')) for item in target_findings],
        'target_supported': any(item.get('status') == 'supported' for item in target_findings),
        'target_attributed': attributed,
        'supported_addresses': supported_addresses,
        'summary': str((state.get('review') or {}).get('summary') or '')[:1000],
        'error': None,
    }


def run_case(case, arm, manifest, timeout, max_rounds=10, max_tools=24):
    binary = manifest['binary']
    focus = case.get('focus') or 'general'
    label = LABELS.get(case.get('truth') or case.get('focus') or '', '漏洞')
    command = [sys.executable, '-X', 'utf8', str(ROOT / 'agent.py'), 'auto']
    if arm == 'local':
        task = (f"只分析 seed 指定的函数 {case['address']} {case['name']} 是否存在{label}；"
                f"seed 已由系统初始取证，不要重复 decompile seed；优先使用本地 "
                f"extract_chains/entry_role/decompile 取证；helper 名称对应的地址可直接解析/反编译；"
                f"被 gate 拒绝时不要重复同一请求，换 function_by_name 或未闭合证据；"
                f"给 finding 或 insufficient_evidence。")
        command += [task, '--binary', binary, '--focus', focus, '--objective', 'balanced',
                    '--seed', case['address'], '--max-rounds', str(max_rounds),
                    '--max-tools', str(max_tools)]
    else:
        rootfs = manifest.get('rootfs') or ''
        task = (f"系统已预先调用 plugin.fwmap.run，其完整结果已压缩为摘要放入证据（tool_reported）；"
                f"请把摘要当全局上下文，不要重复调用；现在只分析 seed 指定的函数 "
                f"{case['address']} {case['name']} 是否存在{label}；"
                f"seed 由系统初始取证，不要重复 decompile seed；优先使用本地 "
                f"extract_chains/entry_role/decompile/function_by_name 取证；helper 名称对应的地址"
                f"可直接解析/反编译；被 gate 拒绝时不要重复同一请求，换 function_by_name 或未闭合证据；"
                f"本地取证标准与普通运行相同：如果 entry_role=handler 且 extract_chains 已给出"
                f"请求源到危险 sink 的链（可经 helper），达到 strict guard 就直接 supported，"
                f"不要把运行时长度/来源实现未证实当作拒绝理由（写入 missing_evidence），"
                f"也不要为了完整性继续扩大无关 helper 探索；"
                f"给 finding 或 insufficient_evidence。")
        prelude_args = json.dumps({'binary': binary, 'rootfs': rootfs}, ensure_ascii=False)
        command += [task, '--binary', binary, '--focus', focus, '--objective', 'balanced',
                    '--seed', case['address'],
                    '--prelude-tool', 'plugin.fwmap.run',
                    '--prelude-args', prelude_args,
                    '--tools', ','.join(loop_tool_allowlist()),
                    '--max-rounds', str(max_rounds), '--max-tools', str(max_tools)]
    try:
        proc = subprocess.run(command, cwd=str(ROOT), capture_output=True, text=True,
                              encoding='utf-8', errors='replace', timeout=timeout)
    except subprocess.TimeoutExpired:
        return {'status': 'timed_out', 'error': 'timeout'}
    folder = _run_dir_from((proc.stdout or '') + '\n' + (proc.stderr or ''))
    if not folder:
        tail = ((proc.stderr or '') + '\n' + (proc.stdout or '')).strip()[-800:]
        return {'status': 'failed', 'error': tail}
    state_path = Path(folder) / 'state.json'
    if not state_path.is_file():
        return {'status': 'failed', 'error': f'no state.json in {folder}'}
    summary = _state_summary(json.loads(state_path.read_text(encoding='utf-8')), case)
    summary['run_dir'] = str(folder)
    return summary


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--manifest', default='bench/agent-eval-expanded.json')
    parser.add_argument('--arms', default='local,loop')
    parser.add_argument('--cases', help='Comma-separated case names (optional)')
    parser.add_argument('--out', required=True)
    parser.add_argument('--timeout', type=int, default=900)
    parser.add_argument('--max-rounds', type=int, default=10)
    parser.add_argument('--max-tools', type=int, default=24)
    args = parser.parse_args()
    manifest = json.loads(Path(args.manifest).read_text(encoding='utf-8'))
    cases = manifest.get('cases') or []
    if args.cases:
        wanted = {item.strip() for item in args.cases.split(',') if item.strip()}
        cases = [case for case in cases if case.get('name') in wanted]
    arms = [item.strip() for item in args.arms.split(',') if item.strip()]
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    rows = []
    for arm in arms:
        for case in cases:
            if arm == 'loop' and not case.get('loop'):
                continue
            print(f"[{arm}] {case['name']} {case['address']}", flush=True)
            result = run_case(case, arm, manifest, args.timeout,
                              max_rounds=args.max_rounds, max_tools=args.max_tools)
            row = {'arm': arm, 'name': case['name'], 'address': case['address'],
                   'label': case.get('label'), 'truth': case.get('truth')}
            row.update(result)
            rows.append(row)
            print(json.dumps({key: row.get(key) for key in
                              ('arm', 'name', 'status', 'review', 'rounds', 'tool_calls',
                               'elapsed_seconds', 'target_supported', 'complete_called')},
                             ensure_ascii=False), flush=True)
    (out / 'results.json').write_text(json.dumps(rows, ensure_ascii=False, indent=2), encoding='utf-8')
    print(f"RESULTS={out / 'results.json'}")


if __name__ == '__main__':
    main()
