"""Interactive menu and command prompt for the local firmware analysis agent."""
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import agent

ROOT = Path(__file__).resolve().parent
MENU = '''
固件静态分析 Agent

先选模块，再选模块内的功能。不同模块可以重复使用相同的功能编号。

模块 1：Mango 候选审查模式
  1  查看 Mango 候选清单
  2  选择候选，文件交接审查（旧审查流程）
  3  选择候选，模型辅助审查（旧审查流程）
  4  选择 Mango 候选，用三阶段方法分析

模块 2：Agent 自主分析模式
  1  扫描已解包固件、筛选 ELF
  2  自主探索单个 ELF（模型选择 IDA 线索，可选调用 Mango）
  3  对指定函数运行三阶段分析
  4  批量分析 ELF（三阶段方法）
  5  继续已有批量任务

模块 3：环境与模型配置
  1  检查环境和 IDA 连接
  2  配置模型接口与密钥
  3  管理本地工具插件

模块 4：结果
  1  打开运行结果目录
  2  对已有批次进行离线 CVE 核对
  3  从本地 NVD/CVE 数据构建离线索引

模块编号：1 Mango / 2 自主分析 / 3 环境配置 / 4 结果 / 0 退出
也可以直接输入 agent.py 子命令；help 查看命令示例，menu 重显菜单。
'''
HELP = '''
命令直接使用 agent.py 的子命令，例如：
  list --results "D:\\分析结果\\cmdi_results.json"
  review --results "D:\\分析结果\\cmdi_results.json" --candidate 2 --mode api
  review --results "D:\\分析结果\\cmdi_results.json" --candidate 1 --mode handoff
  analyze "D:\\固件目录\\httpd" --category cmdi
  explore "D:\\固件目录\\httpd" --focus cmdi --task "检查命令执行参数" --mode api
  study "D:\\固件目录\\httpd" --address 0x401000 --depth 2 --max-tools 128 --max-questions 32 --model
  study "D:\\固件目录\\httpd" --address 0x401000 --model --dynamic --rootfs "D:\\固件目录" --port 80
  dyn "D:\\分析结果\\study-实际目录" --rootfs "D:\\固件目录" --port 80
  batch "D:\\固件目录\\httpd" --focus general --max-candidates 346 --total-tools 20000 --method study
  batch-resume "D:\\分析结果\\batch-实际目录" --max-candidates 5
  cve-verify "D:\\分析结果\\batch-实际目录" --model "Tenda AC20" --version "V16.03.08.12"
  cve-db-build "D:\\漏洞数据\\nvd-json"
  resume "D:\\分析结果\\交接任务目录" --response "D:\\分析结果\\response.json"

路径或任务含空格时使用引号；路径请替换为自己的实际路径。
候选编号从 0 开始。list/review 必须显式填写 --results，review 还需 --candidate。
study 是单函数三阶段分析；batch --method study 是批量三阶段分析。
review 是 Mango 候选的旧审查流程；模块1的功能4会把 Mango 候选函数地址交给 study。
支持前缀 agent.py 或 python -X utf8 agent.py；不执行任意系统命令。
单个命令加 --help 可查看完整参数，如 batch --help。
'''
SUBCOMMANDS = {'study', 'dyn', 'flow', 'doctor', 'test-model', 'scan', 'list', 'review', 'explore',
               'batch', 'batch-resume', 'resume', 'analyze', 'tools', 'plugin',
               'cve-db-build', 'cve-verify'}


def command_args(line):
    # Preserve Windows backslashes while accepting quoted paths/tasks and --flag="value".
    lexer = shlex.shlex(line, posix=True)
    lexer.whitespace_split = True
    lexer.commenters = ''
    lexer.escape = ''
    args = list(lexer)
    if args and args[0].lower() in {'python', 'python.exe', 'py', 'py.exe'}:
        args.pop(0)
        if args[:2] == ['-X', 'utf8']:
            del args[:2]
        if not args or args[0] != 'agent.py':
            raise ValueError('这里只能运行 agent.py 子命令，输入 help 查看示例。')
    if args and args[0] == 'agent.py':
        args.pop(0)
    command_index = 2 if args[:1] == ['--config'] else 0
    if len(args) <= command_index or args[command_index] not in SUBCOMMANDS:
        raise ValueError('未知 Agent 命令，输入 help 查看示例。')
    command = args[command_index]
    options = args[command_index + 1:]
    if '--help' not in options and '-h' not in options:
        def has_value(flag):
            return any(token.startswith(flag + '=') and token != flag + '=' for token in options) or any(
                token == flag and i + 1 < len(options) and not options[i + 1].startswith('--')
                for i, token in enumerate(options))
        if command in {'list', 'review'} and not has_value('--results'):
            raise ValueError('请用 --results 指定 Mango 结果文件；这里不隐式选择旧结果。')
        if command == 'review' and not has_value('--candidate'):
            raise ValueError('请用 --candidate 指定候选编号（从0开始）。')
    return args


def run_agent(args):
    sys.stdout.flush()
    return subprocess.run([sys.executable, '-X', 'utf8', str(ROOT / 'agent.py'), *args], cwd=ROOT)


def path_input(prompt):
    value = input(prompt).strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
        value = value[1:-1]
    return value


def index_input(prompt, count):
    while True:
        value = input(prompt).strip()
        if not value:
            return None
        if value.isascii() and value.isdigit() and int(value) < count:
            return int(value)
        print(f'请输入 0 到 {count - 1} 的编号，或回车取消。')


def choose_results():
    value = path_input('Mango 结果 JSON 文件或输出目录（回车取消）：')
    if not value:
        return None
    path = Path(value).resolve(strict=True)
    if path.is_dir():
        files = [path / name for name in ('cmdi_results.json', 'overflow_results.json')
                 if (path / name).is_file()]
        if not files:
            raise ValueError('该目录没有 cmdi_results.json 或 overflow_results.json。')
        if len(files) > 1:
            for i, item in enumerate(files):
                print(f'{i}: {item.name}')
            index = index_input('选择结果文件编号（回车取消）：', len(files))
            if index is None:
                return None
            path = files[index]
        else:
            path = files[0]
    try:
        data = agent.load_results(path)
    except (AttributeError, TypeError):
        raise ValueError('请选择 Mango 的结果 JSON，文件需要包含 closures 候选列表。') from None
    if any(not isinstance(c, dict) or not isinstance(c.get('sink'), dict) for c in data['closures']):
        raise ValueError('候选格式错误：每项需要 sink 信息。')
    print(f'结果文件：{path}')
    print(f'候选数量：{len(data["closures"])}')
    return path, data


def mango_menu(choice):
    selected = choose_results()
    if selected is None:
        return False
    path, data = selected
    if choice == '2':
        run_agent(['list', '--results', str(path)])
        return True
    if not data['closures']:
        print('没有可审查的候选。')
        return False
    for i, candidate in enumerate(data['closures']):
        sink = candidate['sink']
        print(f'{i}: {sink.get("function", "未知函数")} @ {sink.get("ins_addr", "未知地址")}')
    index = index_input('选择候选编号（从0开始，回车取消）：', len(data['closures']))
    if index is None:
        return False
    run_agent(['review', '--results', str(path), '--candidate', str(index),
               '--mode', 'handoff' if choice == '3' else 'api'])
    return True


def launch_study(binary, address, endpoint=''):
    args = ['study', binary, '--address', address, '--depth', '2',
            '--max-tools', '128', '--max-questions', '32', '--model']
    if endpoint:
        args.extend(['--endpoint', endpoint])
    run_agent(args)


def mango_study():
    selected = choose_results()
    if selected is None:
        return False
    _, data = selected
    if not data['closures']:
        print('没有可分析的 Mango 候选。')
        return False
    for i, candidate in enumerate(data['closures']):
        sink = candidate.get('sink') or {}
        trace = candidate.get('trace') or []
        first = trace[0] if trace and isinstance(trace[0], dict) else {}
        print(f'{i}: {first.get("function", "未知函数")} 起点 {first.get("ins_addr", "未知地址")}；'
              f'汇点 {sink.get("function", "未知函数")} @ {sink.get("ins_addr", "未知地址")}')
    index = index_input('选择候选编号（从0开始，回车取消）：', len(data['closures']))
    if index is None:
        return False
    candidate = data['closures'][index]
    trace = candidate.get('trace') or []
    first = next((item for item in trace if isinstance(item, dict) and item.get('ins_addr')), {})
    sink = candidate.get('sink') or {}
    suggested = first.get('ins_addr') or sink.get('ins_addr')
    if not suggested:
        raise ValueError('候选没有可用的函数地址，无法启动三阶段分析。')
    address = input(f'三阶段分析起始地址（回车使用 {suggested}）：').strip() or suggested
    endpoint = input('网页接口名（可选，直接回车跳过）：').strip()
    binary = data.get('path')
    if not isinstance(binary, str) or not binary.strip():
        binary = path_input('Mango 结果未记录固件路径，请输入与 IDA 当前数据库一致的 ELF（回车取消）：')
        if not binary:
            return False
    print('Mango 仅用于定位候选；后续证据由 study 流程通过 IDA 重新获取。')
    launch_study(binary, address, endpoint)
    return True


def study_prompt():
    binary = path_input('与 IDA 当前数据库一致的 ELF 文件（回车取消）：')
    if not binary:
        return False
    address = input('起始函数地址（例如 0x498798）：').strip()
    if not address:
        return False
    endpoint = input('网页接口名（可选，直接回车跳过）：').strip()
    launch_study(binary, address, endpoint)
    return True


def dyn_prompt():
    folder = path_input('Study 运行目录（含 report.json，回车取消）：')
    if not folder:
        return False
    rootfs = path_input('解包后的 rootfs（可选，回车跳过）：')
    args = ['dyn', folder]
    if rootfs:
        args.extend(['--rootfs', rootfs])
    if input('只生成 PoC、不执行？y/N：').strip().lower() in {'y', 'yes'}:
        args.append('--dry-run')
    run_agent(args)
    return True


def explore_prompt():
    target = path_input('与 IDA 当前数据库一致的 ELF 文件（回车取消）：')
    if not target:
        return False
    focus = input('分析方向 cmdi / overflow / general（默认 general）：').strip().lower() or 'general'
    if focus not in {'cmdi', 'overflow', 'general'}:
        raise ValueError('分析方向请输入 cmdi、overflow 或 general。')
    task = input('分析任务（可选，回车使用默认任务）：').strip()
    allow_mango = input('允许模型按需调用 Mango 吗？y/N：').strip().lower() in {'y', 'yes'}
    args = ['explore', target, '--focus', focus, '--mode', 'api']
    if task:
        args.extend(['--task', task])
    if allow_mango:
        args.append('--allow-mango')
    run_agent(args)
    return True


def batch_prompt():
    target = path_input('与 IDA 当前数据库一致的 ELF 文件（回车取消）：')
    if not target:
        return False
    focus = input('分析方向 general / cmdi / overflow（默认 general）：').strip().lower() or 'general'
    if focus not in {'cmdi', 'overflow', 'general'}:
        raise ValueError('分析方向请输入 general、cmdi 或 overflow。')
    task = input('分析任务（可选，回车使用默认任务）：').strip()
    limit = input('本批最多处理候选数（默认346）：').strip() or '346'
    budget = input('总工具查询预算上限（默认20000）：').strip() or '20000'
    if not limit.isascii() or not limit.isdigit() or int(limit) < 1:
        raise ValueError('候选数量需要是正整数。')
    if not budget.isascii() or not budget.isdigit() or int(budget) < 1:
        raise ValueError('工具预算需要是正整数。')
    args = ['batch', target, '--focus', focus, '--max-candidates', limit,
            '--rounds-per-candidate', '16', '--tools-per-candidate', '96',
            '--discovery-tools', '96', '--total-tools', budget, '--method', 'study']
    if task:
        args.extend(['--task', task])
    run_agent(args)
    return True


def plugin_prompt():
    print('1 查看已注册插件工具')
    print('2 校验插件清单和入口（不运行插件代码）')
    print('3 创建插件模板')
    choice = input('选择插件操作> ').strip()
    if choice == '1':
        run_agent(['tools'])
    elif choice == '2':
        name = input('插件名（回车检查全部）：').strip()
        run_agent(['plugin', 'test', *([name] if name else [])])
    elif choice == '3':
        name = input('新插件名（小写字母开头，可含数字、_、-）：').strip()
        if name:
            run_agent(['plugin', 'init', name])
    else:
        print('无效选择。')
    return True


MODULES = {
    '1': ('Mango 候选审查模式', {
        '1': ('查看候选清单', lambda: menu_action('2')),
        '2': ('文件交接审查', lambda: menu_action('3')),
        '3': ('模型辅助审查（旧审查流程）', lambda: menu_action('4')),
        '4': ('三阶段分析所选 Mango 候选', mango_study),
    }),
    '2': ('Agent 自主分析模式', {
        '1': ('扫描已解包固件、筛选 ELF', lambda: menu_action('7')),
        '2': ('模型自主探索单个 ELF', explore_prompt),
        '3': ('对指定函数运行三阶段分析', study_prompt),
        '4': ('批量三阶段分析 ELF', batch_prompt),
        '5': ('继续已有批量任务', lambda: menu_action('10')),
    }),
    '3': ('环境与模型配置', {
        '1': ('检查环境和 IDA 连接', lambda: menu_action('1')),
        '2': ('配置模型接口与密钥', lambda: menu_action('6')),
        '3': ('管理本地工具插件', plugin_prompt),
    }),
    '4': ('结果', {
        '1': ('打开运行结果目录', lambda: menu_action('5')),
        '2': ('对已有批次进行离线 CVE 核对', lambda: cve_verify_prompt()),
        '3': ('构建离线 NVD/CVE 索引', lambda: cve_db_prompt()),
        '4': ('动态验证已有 Study 目录', dyn_prompt),
    }),
}


def module_menu(module_choice):
    if module_choice not in MODULES:
        raise ValueError('模块请输入 1 到 4。')
    title, actions = MODULES[module_choice]
    while True:
        print(f'\n{title}')
        for key, (label, _) in actions.items():
            print(f'  {key}  {label}')
        print('  0  返回模块选择')
        choice = input(f'{title}，选择功能编号> ').strip()
        if choice in {'0', 'back', '返回'}:
            return
        action = actions.get(choice)
        if action is None:
            print('无效编号，请按当前模块菜单选择。')
            continue
        action[1]()


def menu_action(choice):
    if choice in {'2', '3', '4'}:
        return mango_menu(choice)
    if choice == '1':
        run_agent(['doctor'])
    elif choice == '6':
        subprocess.run([sys.executable, '-X', 'utf8', str(ROOT / 'setup_model.py')], cwd=ROOT)
    elif choice == '5':
        (ROOT / 'runs').mkdir(exist_ok=True)
        os.startfile(str(ROOT / 'runs'))
    elif choice == '7':
        target = path_input('已解包固件目录（回车取消）：')
        if not target:
            return False
        run_agent(['scan', target, '--interactive'])
    elif choice == '8':
        target = path_input('与 IDA 当前数据库一致的 ELF 文件（回车取消）：')
        if not target:
            return False
        task = input('分析任务（回车使用默认任务）：').strip()
        run_agent(['explore', target, '--task', task, '--focus', 'cmdi', '--mode', 'api'])
    elif choice == '9':
        target = path_input('与 IDA 一致的 ELF 文件（回车取消）：')
        if not target:
            return False
        task = input('分析任务（回车使用默认批量检查任务）：').strip()
        limit = input('本次最多分析多少项（默认5，其余保留待处理）：').strip() or '5'
        if not limit.isascii() or not limit.isdigit() or int(limit) < 1:
            raise ValueError('候选数量需要是正整数。')
        run_agent(['batch', target, '--focus', 'cmdi', '--task', task, '--max-candidates', limit])
    elif choice == '10':
        target = path_input('上次 runs/batch-* 运行目录（回车取消）：')
        if not target:
            return False
        run_agent(['batch-resume', target])
    else:
        raise ValueError('请输入菜单编号，或输入 help 查看命令。')
    return True


def cve_verify_prompt():
    target = path_input('batch-* 批次运行目录（回车取消）：')
    if target:
        model = input('设备型号（例如 Tenda AC20，回车跳过）：').strip()
        version = input('固件版本（例如 V16.03.08.12，回车跳过）：').strip()
        command = ['cve-verify', target]
        if model:
            command += ['--model', model]
        if version:
            command += ['--version', version]
        run_agent(command)


def cve_db_prompt():
    source = path_input('已下载并解压的 NVD/CVE JSON 文件或目录（回车取消）：')
    if source:
        run_agent(['cve-db-build', source])


def main():
    os.chdir(ROOT)
    if not (ROOT / 'config.json').exists():
        shutil.copyfile(ROOT / 'config.example.json', ROOT / 'config.json')
    print(MENU, flush=True)
    while True:
        try:
            line = input('选择模块编号或输入 Agent 命令> ').strip()
            if not line:
                continue
            if line.lower() in {'0', 'exit', 'quit'}:
                return
            if line.lower() in {'help', '?'}:
                print(HELP, flush=True)
                continue
            if line.lower() == 'menu':
                print(MENU, flush=True)
                continue
            if line.isascii() and line.isdigit():
                module_menu(line)
            else:
                run_agent(command_args(line))
        except (EOFError, KeyboardInterrupt):
            print('\n已返回终端。未完成批量任务可继续原运行目录。')
            return
        except (ValueError, OSError) as exc:
            print('输入或执行失败：', str(exc))


if __name__ == '__main__':
    main()
