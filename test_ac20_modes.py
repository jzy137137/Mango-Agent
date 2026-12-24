import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent


class AC20ModeConfigTest(unittest.TestCase):
    def test_precision_first_default(self):
        d = json.loads((ROOT / 'config.ghidra.ac20.json').read_text(encoding='utf-8-sig'))
        self.assertFalse(d.get('allow_config_cmdi'))
        self.assertEqual(d.get('ida_backend'), 'ghidra_dump')

    def test_recall_first_opt_in(self):
        d = json.loads((ROOT / 'config.ghidra.ac20.recall.json').read_text(encoding='utf-8-sig'))
        self.assertTrue(d.get('allow_config_cmdi'))
        self.assertEqual(d.get('ida_backend'), 'ghidra_dump')


if __name__ == '__main__':
    unittest.main()
