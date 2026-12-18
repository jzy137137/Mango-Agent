import unittest

from mango.analysis import backward_slice


DIRECT = '''
void handler(void *a1) {
  char *v2 = websGetVar(a1, "mac", "");
  doSystemCmd("cfm mac %s", v2);
}
'''


class TestBackwardSlice(unittest.TestCase):
    def test_direct_source_reaches_sink(self):
        rows = backward_slice.slice_function(DIRECT, only_api="doSystemCmd")
        self.assertTrue(rows)
        complete = [row for row in rows if row.get("status") == "complete"]
        self.assertTrue(complete)
        self.assertEqual(complete[0]["source"]["api"], "websGetVar")
        self.assertEqual(complete[0]["sink"]["via"], "v2")

    def test_constant_is_unresolved(self):
        code = '''
        void handler(void *a1) {
          char *v2 = "fixed";
          doSystemCmd("x %s", v2);
        }
        '''
        rows = backward_slice.slice_function(code, only_api="doSystemCmd")
        self.assertTrue(rows)
        self.assertEqual(rows[0]["status"], "unresolved")

    def test_guard_is_recorded(self):
        code = '''
        void handler(void *a1) {
          char *v2 = websGetVar(a1, "mac", "");
          if (strlen(v2) > 64) return;
          doSystemCmd("x %s", v2);
        }
        '''
        rows = backward_slice.slice_function(code, only_api="doSystemCmd")
        complete = [row for row in rows if row.get("status") == "complete"]
        self.assertTrue(complete)
        self.assertTrue(complete[0]["sink"]["guard_lines"])

    def test_wrapper_is_partial_source(self):
        code = '''
        void handler(void *a1) {
          char *v2 = sub_2BA8C(a1, "mac", "");
          doSystemCmd("x %s", v2);
        }
        '''
        rows = backward_slice.slice_function(code, only_api="doSystemCmd")
        complete = [row for row in rows if row.get("status") == "complete"]
        self.assertTrue(complete)
        self.assertEqual(complete[0]["source"]["api"], "sub_2BA8C")
        self.assertIn("wrapper_origin_unresolved", complete[0]["missing"])

    def test_injected_helper_source(self):
        code = '''
        void handler(void *a1) {
          char *v2 = initIpAddrInfo(a1, "lanIp");
          doSystemCmd("x %s", v2);
        }
        '''
        rows = backward_slice.slice_function(
            code, only_api="doSystemCmd",
            source_apis={"initIpAddrInfo": "external_helper_unresolved"})
        complete = [row for row in rows if row.get("status") == "complete"]
        self.assertTrue(complete)
        self.assertEqual(complete[0]["source"]["api"], "initIpAddrInfo")

    def test_constant_length_is_bounded(self):
        code = '''
        void handler(void *a1) {
          char *v2 = websGetVar(a1, "mac", "");
          char dst[16];
          memcpy(dst, v2, 8);
        }
        '''
        rows = backward_slice.slice_function(code, only_api="memcpy")
        complete = [row for row in rows if row.get("status") == "complete"]
        self.assertTrue(complete)
        self.assertTrue(complete[0]["memory_write"]["bounded"])


if __name__ == "__main__":
    unittest.main()
