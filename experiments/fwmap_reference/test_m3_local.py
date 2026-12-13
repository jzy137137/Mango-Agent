import unittest

import m3_local


class TestM3Local(unittest.TestCase):
    def test_websgetvar_to_system(self):
        code = 'void f(void *a1){char *v2 = websGetVar(a1,"x","");system(v2);}'
        rows = m3_local.analyze("f", "0x1000", code)
        self.assertTrue(rows)
        self.assertEqual(rows[0]["source_api"], "websGetVar")
        self.assertEqual(rows[0]["sink"], "system")


if __name__ == "__main__":
    unittest.main()
