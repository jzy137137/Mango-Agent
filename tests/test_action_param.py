"""Regression tests for parsed action-parameter -> shell-wrapper recovery."""
import unittest

from mango.analysis import action_param
from mango.rules import keep_rules
from mango.tools import batch_analysis as batcher
from mango.tools.study_pipeline import select_auto_chains


class FakeIDA:
    def __init__(self, lines):
        self.lines = [{"line": i, "text": text} for i, text in enumerate(lines)]

    def execute(self, tool, args):
        if tool == "decompiler_info":
            return {"lines": self.lines}
        raise ValueError(tool)


TZ_FUNCTION = [
    "int sub_1(int a1, int a2, int a3)",
    "{",
    "  v3 = (const char **)(a1 + 32 * a2 + 24);",
    "  v5 = 0LL;",
    "  do",
    "  {",
    "    v8 = *(v3 - 2);",
    "    if ( !strcmp(v8, \"TZLocation\") )",
    "      v5 = *v3;",
    "    v3 += 4;",
    "  }",
    "  while ( v3 != v4 );",
    "  if ( v5 )",
    "  {",
    "    v9 = syscall(178LL);",
    "    _exec_cmd(",
    "      v9,",
    "      \"ws-hnap/SetTimeSettings.c\",",
    "      \"process_SetTimeSettings_action\",",
    "      80LL,",
    "      \"fota -T %s&\",",
    "      v5);",
    "  }",
    "}",
]


class TestActionParam(unittest.TestCase):
    def test_parsed_tzlocation_to_multiline_exec_cmd(self):
        chains = action_param.analyze(FakeIDA(TZ_FUNCTION), "0x2000")
        self.assertEqual(len(chains), 1)
        chain = chains[0]
        self.assertEqual(chain["source"]["api"], "action_parameter")
        self.assertEqual(chain["source"]["source_param"], "TZLocation")
        self.assertEqual(chain["sink"]["api"], "system")
        self.assertEqual(chain["sink"]["wrapper"], "_exec_cmd")
        self.assertEqual(chain["sink"]["sink_category"], "ci")
        self.assertEqual(chain["chain_engine"], "action_param")
        self.assertEqual(chain["sink"]["index"], 15)  # start of multiline call
        self.assertEqual(chain["sink"]["via"], "v5")
        self.assertEqual(keep_rules.classify(chain), ("keep", ""))

    def test_no_parameter_compare_is_not_a_source(self):
        lines = ["int f(int a1)", "{", "system(a1);", "}"]
        self.assertEqual(action_param.analyze(FakeIDA(lines), "0x1000"), [])

    def test_format_conversion_s_does_not_taint_variable_s(self):
        # Before the literal-stripping fix this produced a false keep: the
        # local variable ``s`` matched ``%s`` in an unrelated printf format.
        lines = [
            "int f(int a1)",
            "{",
            "  if ( !strcmp(v10, \"ConnectionRequestPassword\") )",
            "    s = *v5;",
            "  printf(\"before set ACSPassword =%s\\n\", v4);",
            "  sprintf((char *)&v37, \"dtauth encrypt %s\", (const char *)&v47);",
            "  system((const char *)&v37);",
            "}",
        ]
        self.assertEqual(action_param.analyze(FakeIDA(lines), "0x3000"), [])

    def test_auto_uses_action_param_last(self):
        chain = {"source": {"api": "action_parameter"}, "sink": {"api": "system"}}
        selected, used = select_auto_chains([], [], [], [chain])
        self.assertEqual(used, "action_param")
        self.assertEqual(selected, [chain])

    def test_cmdi_discovery_includes_vendor_shell_wrapper(self):
        self.assertIn("_exec_cmd", batcher.SINKS["cmdi"])

    def test_cross_function_stack_field_to_sink(self):
        # Mirrors 462490 -> 461E60 (copy field) -> 462000 (field -> shell).
        infos = {
            "0x5000": [{"line": 0, "text": "int sub_caller(int a1, int a2)"},
                       {"line": 1, "text": "{"},
                       {"line": 2, "text": "  __int64 v11; // [xsp+58h] [xbp+58h]"},
                       {"line": 3, "text": "  __int64 v16; // [xsp+80h] [xbp+80h]"},
                       {"line": 4, "text": "  __int64 v19[23]; // [xsp+98h] [xbp+98h]"},
                       {"line": 5, "text": "  if ( !strcmp(v5, \"TZLocation\") )"},
                       {"line": 6, "text": "    v16 = *v3;"},
                       {"line": 7, "text": "  sub_copy(0, (int)&v11, (int)v19);"},
                       {"line": 8, "text": "  sub_sink((int)v19);"},
                       {"line": 9, "text": "}"}],
            "0x5100": [{"line": 0, "text": "int sub_copy(int a1, __int64 a2, __int64 a3)"},
                       {"line": 1, "text": "{"},
                       {"line": 2, "text": "  v12 = *(const char **)(a2 + 40);"},
                       {"line": 3, "text": "  snprintf((char *)(a3 + 0x8C), 0x21uLL, \"%s\", v12);"},
                       {"line": 4, "text": "}"}],
            "0x5200": [{"line": 0, "text": "int sub_sink(__int64 a1)"},
                       {"line": 1, "text": "{"},
                       {"line": 2, "text": "  v12 = (const char *)(a1 + 0x8C);"},
                       {"line": 3, "text": "  _exec_cmd(v13, \"x.c\", \"f\", 1LL, \"fota -T %s&\", v12);"},
                       {"line": 4, "text": "}"}],
        }

        class CrossIDA:
            def execute(self, tool, args):
                if tool == "decompiler_info":
                    return {"lines": infos[args["address"].lower()]}
                if tool == "function_by_name":
                    name = args["name"]
                    return {"sub_copy": {"address": "0x5100"},
                            "sub_sink": {"address": "0x5200"}}[name]
                raise ValueError(tool)

        chains = action_param.analyze(CrossIDA(), "0x5000")
        self.assertEqual(len(chains), 1)
        chain = chains[0]
        self.assertEqual(chain["source"]["source_param"], "TZLocation")
        self.assertEqual(chain["sink"]["wrapper"], "_exec_cmd")
        self.assertEqual(chain["sink"]["index"], 8)  # caller callsite
        self.assertEqual(chain["sink"]["callee_index"], 3)
        self.assertEqual(chain["sink"]["callee_address"], "0x5200")


if __name__ == "__main__":
    unittest.main()
