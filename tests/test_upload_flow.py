"""Regression tests for multipart upload-filename -> shell wrapper recovery."""
import unittest

from mango.analysis import upload_flow
from mango.rules import keep_rules, rule_gate
from mango.tools.study_pipeline import select_auto_chains


def _sid(text):
    return {"line": 0, "text": text}


class FakeIDA:
    def __init__(self, lines):
        self.lines = lines

    def execute(self, tool, args):
        if tool == "decompiler_info":
            return {"lines": [_sid(line) for line in self.lines]}
        raise ValueError(tool)


class TestUploadFlow(unittest.TestCase):
    def _lines(self, mask=';&| ><'):
        return [
            "int sub_1(int a1, char *buf, int n)",
            "{",
            "v21 = v20 + 3;",
            'if ( !strncmp(v21, "filename", 8uLL) )',
            "{",
            f'v23 = strpbrk(v21, "{mask}");',
            'v24 = strstr(v21, "../");',
            "ptr = strdup(v21);",
            "v164 = ptr + 10;",
            "snprintf(s, 0x400uLL, \"%s/%s\", \"/tmp\", v164);",
            "s = (char *)(a1 + 0x5D9);",
            '_exec_cmd(v140, "ws-flupl/ws_flupl.c", "put_data", 815LL, '
            '"chmod 666 \\"%s\\"", (const char *)(a1 + 0x5D9));',
            "}",
            "}",
        ]

    def test_filename_to_exec_cmd_window(self):
        chains = upload_flow.analyze(FakeIDA(self._lines()), "0x1000", "E0001")
        self.assertEqual(len(chains), 1)
        chain = chains[0]
        self.assertEqual(chain["source"]["api"], "multipart_filename")
        self.assertEqual(chain["source"]["source_param"], "filename")
        self.assertEqual(chain["sink"]["api"], "system")
        self.assertEqual(chain["sink"]["wrapper"], "_exec_cmd")
        self.assertEqual(chain["sink"]["sink_category"], "ci")
        self.assertEqual(chain["chain_engine"], "upload_filename")
        self.assertEqual(chain["evidence_id"] if "evidence_id" in chain
                         else chain["sink"]["evidence_id"], "E0001")
        self.assertEqual(chain["guard_bypass"]["missing_chars"], ["$", "`"])
        self.assertIsNone(chain["validated"])
        self.assertEqual(rule_gate.classify(chain)[0], "ambiguous")
        self.assertEqual(keep_rules.classify(chain), ("keep", ""))

    def test_complete_metachar_mask_needs_review(self):
        # Backtick and dollar are included, so the generic gate treats the
        # filter as a validator and sends this candidate to manual review.
        chains = upload_flow.analyze(
            FakeIDA(self._lines(mask=";&| ><$`")), "0x1000")
        self.assertEqual(len(chains), 1)
        self.assertEqual(chains[0]["guard_bypass"]["missing_chars"], [])
        self.assertEqual(chains[0]["validated"], "strpbrk")
        self.assertEqual(keep_rules.classify(chains[0]), ("review", "validated-by-strpbrk"))

    def test_non_upload_function_gets_no_chain(self):
        lines = ["int f(int a1)", "{", "system(a1);", "}"]
        self.assertEqual(upload_flow.analyze(FakeIDA(lines), "0x1000"), [])

    def test_strstr_filename_and_struct_field_alias(self):
        # The cfgsave-style parser embeds the filename inside a longer header
        # literal and strncpy's it into a struct field; a later snprintf reads
        # that field and passes the result to the same _exec_cmd wrapper.
        lines = [
            "int sub_2(int a1, char *haystack, int n)",
            "{",
            'v7 = strstr(haystack, "; filename=\\"");',
            "v8 = v7 + 12;",
            "v9 = strchr(v7 + 12, 34);",
            'strncpy((char *)(a1 + 0x3F1), v8, v9 - v8);',
            'snprintf(v41, 0x50uLL, "/tmp/%s", (const char *)(a1 + 0x3F1));',
            '_exec_cmd(v22, "ws_cfgsave.c", "put_data", 457LL, '
            '"txtConfig commit %s", v41);',
            "}",
        ]
        chains = upload_flow.analyze(FakeIDA(lines), "0x2000")
        self.assertEqual(len(chains), 1)
        self.assertEqual(chains[0]["source"]["index"], 2)
        self.assertEqual(chains[0]["sink"]["via"], "v41")
        self.assertEqual(chains[0]["sink"]["wrapper"], "_exec_cmd")

    def test_select_auto_uses_upload_last(self):
        chain = {"source": {"api": "multipart_filename"},
                 "sink": {"api": "system"}}
        selected, used = select_auto_chains([], [], [chain])
        self.assertEqual(used, "upload_filename")
        self.assertEqual(selected, [chain])


if __name__ == "__main__":
    unittest.main()
