import unittest

import helper_copy_rule as hcr

HANDLER = '''void h(int p)
{
  char buf [72];
  int x;
  x = websGetVar(p,"PPPOEPassword");
  sub_4F87C(x,buf);
  return;
}'''

HELPER = '''char * sub_4F87C(char *param_1,char *param_2)
{
  char *local_10;
  char *local_c;
  if ((param_1 != (char *)0x0) && (local_10 = param_2, local_c = param_1, param_2 != (char *)0x0)) {
    for (; *local_c != '\\0'; local_c = local_c + 1) {
      *local_10 = *local_c;
      local_10 = local_10 + 1;
    }
    *local_10 = '\\0';
  }
  return param_1;
}'''

BOUNDED_HELPER = '''char * sub_4F87C(char *param_1,char *param_2)
{
  int i;
  for (i = 0; i < 31 && param_1[i] != '\\0'; i = i + 1) {
    param_2[i] = param_1[i];
  }
  param_2[i] = '\\0';
  return param_1;
}'''


class FakeIDA:
    def __init__(self, handler=HANDLER, helper=HELPER):
        self.handler = handler
        self.helper = helper

    def execute(self, tool, args):
        if tool == 'decompile':
            return self.handler if args['address'] == '0x100' else self.helper
        if tool == 'function_by_name':
            return {'address': '0x200', 'name': args['name'], 'size': '0xac'}
        raise AssertionError(tool)


class HelperCopyRuleTest(unittest.TestCase):
    def test_unbounded_copy_helper_chain(self):
        rows = hcr.analyze(FakeIDA(), '0x100')
        self.assertEqual(len(rows), 1)
        c = rows[0]
        self.assertEqual(c['chain_engine'], 'helper_copy_rule')
        self.assertEqual(c['source']['api'], 'websGetVar')
        self.assertEqual(c['source']['kind'], 'external_input_candidate')
        self.assertEqual(c['source']['source_param'], 'PPPOEPassword')
        self.assertEqual(c['sink']['helper'], 'sub_4F87C')
        self.assertEqual(c['sink']['sink_category'], 'bof')
        self.assertEqual(c['sink']['api'], 'unbounded_copy')

    def test_bounded_helper_is_not_flagged(self):
        rows = hcr.analyze(FakeIDA(helper=BOUNDED_HELPER), '0x100')
        self.assertEqual(rows, [])

    def test_no_request_source_is_not_flagged(self):
        h = HANDLER.replace('x = websGetVar(p,"PPPOEPassword");', 'x = "constant";')
        rows = hcr.analyze(FakeIDA(handler=h), '0x100')
        self.assertEqual(rows, [])


if __name__ == '__main__':
    unittest.main()
