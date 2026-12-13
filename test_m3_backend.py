import json
import tempfile
import unittest
from pathlib import Path

import m3_backend


class TestM3Backend(unittest.TestCase):
    def test_existing_cache_is_reused(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "flow.json"
            cache.write_text(json.dumps({"chains": []}), encoding="utf-8")
            result = m3_backend.ensure_flow(
                Path(tmp) / "binary", cache,
                Path(tmp) / "fwmap", Path(tmp) / "ghidra")
            self.assertEqual(Path(result), cache)
            self.assertEqual(json.loads(cache.read_text(encoding="utf-8")),
                             {"chains": []})


if __name__ == "__main__":
    unittest.main()
