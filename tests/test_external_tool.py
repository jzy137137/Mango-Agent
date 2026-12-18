"""Synthetic process results; these tests do not run Mango."""
import hashlib
import tempfile
import unittest
import subprocess
from pathlib import Path
from unittest.mock import patch, MagicMock
import agent
from mango.tools.external_tool import ExternalTool


class TestExternalTool(unittest.TestCase):
    def test_local_timeout_configuration_and_model_ceiling(self):
        from mango.tools.external_tool import external_limits
        self.assertEqual(external_limits({}), (1800, 3600, 1))
        with self.assertRaises(ValueError):
            external_limits({'mango_timeout_seconds': True})
        with self.assertRaises(ValueError):
            external_limits({'mango_timeout_seconds': 1200, 'mango_max_timeout_seconds': 900})
        with tempfile.TemporaryDirectory(dir=agent.ROOT) as folder:
            binary = Path(folder) / 'input'
            binary.write_bytes(b'\x7fELFSYNTHETIC')
            sha = hashlib.sha256(binary.read_bytes()).hexdigest()
            tool = ExternalTool({'mango_python': 'fake', 'mango_source': 'fake',
                              'mango_timeout_seconds': 1800, 'mango_max_timeout_seconds': 2400}, binary, sha, folder)
            with self.assertRaises(ValueError):
                tool.execute({'category': 'cmdi', 'timeout_seconds': 2401})
            proc = MagicMock()
            proc.wait.return_value = 0
            with patch('mango.tools.external_tool.subprocess.Popen', return_value=proc), patch('agent.load_results', return_value={'sha256': sha, 'closures': []}):
                tool.execute({'category': 'cmdi', 'timeout_seconds': 1800})
            proc.wait.assert_called_once_with(timeout=1800)

    def test_structured_decision_dispatch(self):
        ida = agent.IDA({'ida_url': 'http://localhost', 'timeout_seconds': 1})
        ida.mango = MagicMock()
        ida.mango.execute.return_value = {'analysis': {'closures': []}}
        state = {'round': 0, 'seen': [], 'tool_calls': 0, 'evidence': []}
        decision = {'action': 'tools', 'requests': [{'tool': 'mango',
                    'args': {'category': 'cmdi', 'timeout_seconds': 30}, 'reason': 'synthetic'}]}
        agent.apply_decision(state, decision, ida, {'max_tool_calls': 2})
        ida.mango.execute.assert_called_once_with(decision['requests'][0]['args'])
        self.assertTrue(state['evidence'][0]['ok'])

    def test_validation_budget_and_success(self):
        with tempfile.TemporaryDirectory(dir=agent.ROOT) as folder:
            binary = Path(folder) / 'input'
            binary.write_bytes(b'\x7fELFSYNTHETIC')
            sha = hashlib.sha256(binary.read_bytes()).hexdigest()
            tool = ExternalTool({'mango_python': 'fake', 'mango_source': 'fake'}, binary, sha, folder)
            for args in ({}, {'category': 'bad', 'timeout_seconds': 2},
                         {'category': 'cmdi', 'timeout_seconds': True}):
                with self.assertRaises(ValueError):
                    tool.execute(args)
            proc = MagicMock()
            proc.wait.return_value = 0
            with patch('mango.tools.external_tool.subprocess.Popen', return_value=proc), patch('agent.load_results', return_value={'sha256': sha, 'closures': []}):
                result = tool.execute({'category': 'cmdi', 'timeout_seconds': 2})
            self.assertEqual(result['analysis']['closures'], [])
            with self.assertRaises(ValueError):
                tool.execute({'category': 'overflow', 'timeout_seconds': 2})

    def test_timeout_and_exit_failure_logged(self):
        for timeout in (False, True):
            with tempfile.TemporaryDirectory(dir=agent.ROOT) as folder:
                binary = Path(folder) / 'input'
                binary.write_bytes(b'\x7fELFSYNTHETIC')
                tool = ExternalTool({'mango_python': 'fake', 'mango_source': 'fake'}, binary,
                                 hashlib.sha256(binary.read_bytes()).hexdigest(), folder)
                proc = MagicMock()
                proc.wait.side_effect = [subprocess.TimeoutExpired('fake', 1), 0] if timeout else [7]
                with patch('mango.tools.external_tool.subprocess.Popen', return_value=proc), patch('mango.tools.external_tool.subprocess.run'):
                    with self.assertRaises(RuntimeError):
                        tool.execute({'category': 'cmdi', 'timeout_seconds': 1})
                status = agent.read_json(next(Path(folder).glob('mango-tool-*/status.json')))
                self.assertEqual(status['status'], 'timeout' if timeout else 'error')


if __name__ == '__main__':
    unittest.main()
