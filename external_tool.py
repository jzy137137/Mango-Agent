"""Bound-target static Mango tool. No model-controlled executable or output path."""
import hashlib
import os
from pathlib import Path
import re
import subprocess
import time
import uuid


def external_limits(config):
    """Only local configuration controls the resource ceiling, never model input."""
    default = config.get('mango_timeout_seconds', 1800)
    maximum = config.get('mango_max_timeout_seconds', 3600)
    budget = config.get('max_mango_calls', 1)
    if type(maximum) is not int or maximum < 1:
        raise ValueError('mango_max_timeout_seconds must be a positive integer')
    if type(default) is not int or not 1 <= default <= maximum:
        raise ValueError('mango_timeout_seconds must be within the configured ceiling')
    if type(budget) is not int or budget < 0:
        raise ValueError('max_mango_calls must be a nonnegative integer')
    return default, maximum, budget


class ExternalTool:
    def __init__(self, config, binary, expected_sha256, output_root):
        self.config = config
        self.binary = Path(binary).resolve(strict=True)
        self.expected = expected_sha256
        self.root = Path(output_root)
        self.calls = 0
        self.default_timeout, self.max_timeout, self.budget = external_limits(config)

    def execute(self, args):
        from agent import save_json, load_results
        required = {'category', 'timeout_seconds'}
        allowed = required | {'sink', 'concise'}
        if not isinstance(args, dict) or not required <= set(args) <= allowed:
            raise ValueError('mango requires category, timeout_seconds and optional sink/concise')
        category, timeout = args['category'], args['timeout_seconds']
        sink = str(args.get('sink') or '').strip()
        concise = args.get('concise', False)
        if category not in ('cmdi', 'overflow'):
            raise ValueError('Unsupported Mango category')
        if type(timeout) is not int or not 1 <= timeout <= self.max_timeout:
            raise ValueError(f'Mango timeout must be an integer in 1..{self.max_timeout}')
        if sink and not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', sink):
            raise ValueError('Mango sink must be a function name')
        if type(concise) is not bool:
            raise ValueError('Mango concise must be a boolean')
        if self.calls >= self.budget:
            raise ValueError('Mango query budget exhausted')
        self.calls += 1
        target = self.root / ('mango-tool-' + uuid.uuid4().hex)
        target.mkdir(parents=True)
        status = {'status': 'started', 'started_at': time.time(), 'args': args}
        save_json(target / 'status.json', status)
        try:
            with self.binary.open('rb') as binary_stream:
                magic = binary_stream.read(4)
            if magic != b'\x7fELF':
                raise ValueError('Target must be an ELF file')
            if hashlib.sha256(self.binary.read_bytes()).hexdigest() != self.expected:
                raise ValueError('Bound target SHA256 mismatch')
            cmd = self._command(category, sink, concise, target)
            save_json(target / 'invocation.json', {'command': cmd, 'timeout': timeout,
                                                   'sha256': self.expected})
            env = dict(os.environ, PYTHONUTF8='1', PYTHONUNBUFFERED='1',
                       PYTHONPATH=self.config['mango_source'])
            with (target / 'run.log').open('w', encoding='utf-8') as log:
                proc = subprocess.Popen(cmd, env=env, stdout=log, stderr=subprocess.STDOUT)
                try:
                    code = proc.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    if os.name == 'nt':
                        subprocess.run(['taskkill', '/PID', str(proc.pid), '/T', '/F'],
                                       capture_output=True, timeout=15)
                    proc.kill()
                    proc.wait(timeout=15)
                    partial = self._partial_result(target, category)
                    if partial:
                        status['status'] = 'partial'
                        status['partial'] = True
                        return {
                            'analysis': partial,
                            'partial': True,
                            'timeout': True,
                            'log_directory': str(target),
                            'notice': ('Mango timed out; partial static candidates only; '
                                       'treat them as hypotheses, not a complete run'),
                        }
                    status['status'] = 'timeout'
                    raise RuntimeError('Mango timed out')
            status['exit_code'] = code
            if code:
                raise RuntimeError('Mango exited unsuccessfully')
            result = load_results(target / (category + '_results.json'))
            if result.get('sha256', '').lower() != self.expected.lower():
                raise ValueError('Mango output SHA256 mismatch')
            status['status'] = 'completed'
            return {'analysis': result, 'log_directory': str(target),
                    'notice': 'Static candidates only; human verification required'}
        except Exception as exc:
            status.update(error=str(exc))
            if status['status'] != 'timeout':
                status['status'] = 'error'
            raise RuntimeError(f'{exc}; logs: {target}') from exc
        finally:
            status['finished_at'] = time.time()
            save_json(target / 'status.json', status)

    def _partial_result(self, target, category):
        """Use a result file written before timeout only if it is self-consistent."""
        from agent import load_results
        path = target / (category + '_results.json')
        if not path.exists():
            return None
        try:
            result = load_results(path)
        except Exception:
            return None
        if not isinstance(result, dict) or not result.get('closures'):
            return None
        if result.get('sha256', '').lower() != self.expected.lower():
            return None
        return result

    def _command(self, category, sink, concise, target):
        cmd = [self.config['mango_python'], '-m', 'argument_resolver.analysis.mango',
               str(self.binary), '--category', category, '--results', str(target)]
        if sink:
            cmd += ['--sink', sink]
        if concise:
            cmd.append('--concise')
        return cmd
