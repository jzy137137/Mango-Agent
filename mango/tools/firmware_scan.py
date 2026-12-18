"""Connect fwmap's ELF ranking to the existing Mango analysis command."""
import hashlib
import json
import subprocess
import sys
import uuid
from pathlib import Path

from surface_scan.scan import scan

ROOT = Path(__file__).resolve().parents[2]


def scan_firmware(target, top=10, max_size=40, interactive=False, config_path=None):
    target = Path(target).resolve(strict=True)
    if not target.is_dir():
        raise ValueError('请选择已经解包的固件目录，例如包含 bin、etc、lib 的 rootfs')
    if top < 1 or max_size < 1:
        raise ValueError('top 和 max-size 必须大于 0')
    print('正在扫描 ELF 并按攻击面特征排序……', flush=True)
    result = scan(str(target), max_size=max_size * 1024 * 1024)
    candidates = result.targets[:top]
    report = result.to_dict()
    report['ranking_source'] = 'hhd-yry/fwmap@2c9a17b9708faf3e35bc551bca99d7a9fdb49805'
    report['max_size_mb'] = max_size
    for candidate, row in zip(candidates, report['targets']):
        row['sha256'] = hashlib.sha256(Path(candidate.abs_path).read_bytes()).hexdigest()
    output = ROOT / 'runs' / ('scan-' + uuid.uuid4().hex[:10])
    output.mkdir(parents=True)
    report_path = output / 'ranking.json'
    report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
    print(f'检查了 {result.files_seen} 个文件，识别出 {result.elf_count} 个 ELF。')
    print(f'单文件扫描上限 {max_size} MB。分数表示审查优先级，仍需验证实际数据流。')
    print('序号  分数  架构        角色               文件')
    for number, candidate in enumerate(candidates, 1):
        print(f'{number:>4}  {candidate.score:>4}  {candidate.arch:<10}  '
              f'{candidate.role:<18} {candidate.rel_path}')
        print('      ' + '；'.join(f'{signal.label} ({signal.weight:+d})'
                                  for signal in candidate.signals))
    print(f'完整排序和评分依据已保存到 {report_path}')
    if not candidates:
        print('没有发现可分析的 ELF，请检查是否已解出真正的文件系统目录。')
        return
    if not interactive:
        return
    while True:
        try:
            choice = input('\n输入序号将该 ELF 交给 Mango 分析命令注入，直接回车返回菜单：').strip()
        except (EOFError, KeyboardInterrupt):
            return
        if not choice:
            return
        if choice.isascii() and choice.isdigit() and 1 <= int(choice) <= len(candidates):
            break
        print(f'请输入 1 到 {len(candidates)}，或直接回车。')
    index = int(choice) - 1
    binary = Path(candidates[index].abs_path)
    expected = report['targets'][index]['sha256']
    if hashlib.sha256(binary.read_bytes()).hexdigest() != expected:
        raise ValueError('选中的 ELF 在扫描后发生变化，请重新扫描')
    command = [sys.executable, '-X', 'utf8', str(ROOT / 'agent.py')]
    if config_path:
        command.extend(['--config', str(config_path)])
    command.extend(['analyze', str(binary), '--category', 'cmdi'])
    subprocess.run(command, cwd=ROOT, check=True)
