import unittest

from mango.analysis.auth_logic_rules import find_attacker_controlled_hmac_prefix_compare


class AuthLogicRuleTests(unittest.TestCase):
    def test_finds_cve_2026_7554_hmac_prefix_compare_shape(self):
        code = """
        v22 = (unsigned __int8 *)HMAC(v18, a1 + 0x22, v19, s, v20, 0LL, 0LL);
        v25 = strlen(v28);
        if ( strncmp(v29, v28, v25) )
          return 0LL;
        """
        hit = find_attacker_controlled_hmac_prefix_compare(code)
        self.assertIsNotNone(hit)
        self.assertEqual(hit["rule"], "attacker_controlled_hmac_prefix_compare")
        self.assertEqual(hit["length_var"], "v25")
        self.assertEqual(hit["length_operand"], "v28")
        self.assertIn("strncmp(v29, v28, v25)", hit["compare_line"])

    def test_constant_length_is_not_flagged(self):
        code = "HMAC(k, a, n, d, n, 0, 0);\nif ( strncmp(v29, v28, 64) ) return 0;"
        self.assertIsNone(find_attacker_controlled_hmac_prefix_compare(code))

    def test_non_hmac_code_is_not_flagged(self):
        code = "v25 = strlen(v28);\nif ( strncmp(v29, v28, v25) ) return 0;"
        self.assertIsNone(find_attacker_controlled_hmac_prefix_compare(code))


if __name__ == "__main__":
    unittest.main()
