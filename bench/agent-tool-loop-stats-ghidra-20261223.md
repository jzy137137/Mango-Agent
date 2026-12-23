# Agent tool-loop evidence (DeepSeek + Ghidra)

## accuracy-ghidra-seeded-r0

```json
{
  "api_cases": 34,
  "model_requests": 116,
  "tool_calls": 325,
  "mean_rounds": 3.38,
  "mean_tool_calls": 9.56,
  "rounds_distribution": {
    "2": 14,
    "3": 5,
    "4": 7,
    "5": 4,
    "6": 4
  },
  "tool_calls_distribution": {
    "7": 15,
    "9": 3,
    "10": 4,
    "11": 3,
    "12": 4,
    "13": 1,
    "14": 2,
    "15": 1,
    "16": 1
  },
  "supported_needing_more_than_2_rounds": []
}
```

Tool usage: `decompile=115, classify_source=36, functions=34, string_page=34, entry_role=34, extract_chains=34, function_by_name=17, backward_slices=8, callees=6, flow_chains=3, callers=2, map_endpoints=1, xrefs=1`

Example tool sequences:

- (9 runs) `functions -> string_page -> decompile -> entry_role -> extract_chains -> classify_source -> decompile`
- (4 runs) `functions -> string_page -> decompile -> extract_chains -> entry_role -> classify_source -> decompile`
- (1 runs) `functions -> string_page -> decompile -> entry_role -> extract_chains -> classify_source -> decompile -> function_by_name -> decompile -> callees -> decompile -> function_by_name -> function_by_name -> decompile -> decompile`
- (1 runs) `functions -> string_page -> decompile -> entry_role -> extract_chains -> classify_source -> decompile -> decompile -> decompile -> decompile`
- (1 runs) `functions -> string_page -> decompile -> extract_chains -> entry_role -> classify_source -> decompile -> decompile -> decompile -> function_by_name -> decompile -> decompile`
- (1 runs) `functions -> string_page -> decompile -> extract_chains -> entry_role -> classify_source -> backward_slices -> decompile -> decompile -> decompile`
- (1 runs) `functions -> string_page -> decompile -> entry_role -> extract_chains -> decompile -> decompile -> backward_slices -> decompile -> classify_source -> function_by_name -> decompile`
- (1 runs) `functions -> string_page -> decompile -> entry_role -> extract_chains -> decompile -> decompile -> classify_source -> classify_source -> map_endpoints -> decompile`

## blind-ranked-ghidra

```json
{
  "api_cases": 52,
  "model_requests": 139,
  "tool_calls": 434,
  "mean_rounds": 2.67,
  "mean_tool_calls": 8.35,
  "rounds_distribution": {
    "2": 25,
    "3": 19,
    "4": 8
  },
  "tool_calls_distribution": {
    "6": 1,
    "7": 28,
    "8": 1,
    "9": 9,
    "10": 5,
    "11": 3,
    "12": 5
  },
  "supported_needing_more_than_2_rounds": [
    {
      "case": "formSetFirewallCfg",
      "rounds": 3,
      "tool_calls": 8
    },
    {
      "case": "formSetPPTPUserList",
      "rounds": 3,
      "tool_calls": 9
    },
    {
      "case": "saveParentControlInfo",
      "rounds": 3,
      "tool_calls": 10
    },
    {
      "case": "fromSetIpMacBind",
      "rounds": 3,
      "tool_calls": 9
    },
    {
      "case": "setSchedWifi",
      "rounds": 3,
      "tool_calls": 7
    },
    {
      "case": "formWifiBasicSet",
      "rounds": 3,
      "tool_calls": 7
    },
    {
      "case": "fromSetWirelessRepeat",
      "rounds": 3,
      "tool_calls": 9
    },
    {
      "case": "formSetClientState",
      "rounds": 3,
      "tool_calls": 9
    },
    {
      "case": "formSetSpeedWan",
      "rounds": 3,
      "tool_calls": 10
    },
    {
      "case": "formSetQosBand",
      "rounds": 3,
      "tool_calls": 9
    },
    {
      "case": "form_fast_setting_internet_set",
      "rounds": 3,
      "tool_calls": 11
    },
    {
      "case": "formSetCfm",
      "rounds": 3,
      "tool_calls": 9
    },
    {
      "case": "formWriteFacMac",
      "rounds": 4,
      "tool_calls": 12
    },
    {
      "case": "fromWizardHandle",
      "rounds": 3,
      "tool_calls": 10
    },
    {
      "case": "fromAdvSetLanip",
      "rounds": 4,
      "tool_calls": 12
    },
    {
      "case": "formsetNotUpgrade",
      "rounds": 3,
      "tool_calls": 9
    },
    {
      "case": "fromAddressNat",
      "rounds": 4,
      "tool_calls": 10
    },
    {
      "case": "addWifiMacFilter",
      "rounds": 4,
      "tool_calls": 9
    },
    {
      "case": "formWifiMacFilterSet",
      "rounds": 3,
      "tool_calls": 11
    },
    {
      "case": "formExpandDlnaFile",
      "rounds": 3,
      "tool_calls": 9
    },
    {
      "case": "formDLNAserver",
      "rounds": 4,
      "tool_calls": 12
    }
  ]
}
```

Tool usage: `decompile=134, classify_source=60, string_page=53, functions=52, entry_role=52, extract_chains=52, function_by_name=17, backward_slices=6, callees=4, flow_chains=2, auth_profile=1, map_endpoints=1`

Example tool sequences:

- (18 runs) `functions -> string_page -> decompile -> entry_role -> extract_chains -> classify_source -> decompile`
- (3 runs) `functions -> string_page -> decompile -> entry_role -> extract_chains -> classify_source -> function_by_name`
- (2 runs) `functions -> string_page -> decompile -> entry_role -> extract_chains -> classify_source -> decompile -> decompile -> decompile`
- (2 runs) `functions -> string_page -> decompile -> extract_chains -> entry_role -> classify_source -> decompile`
- (1 runs) `functions -> string_page -> decompile -> entry_role -> extract_chains -> classify_source -> backward_slices -> decompile`
- (1 runs) `functions -> string_page -> decompile -> extract_chains -> entry_role -> classify_source -> flow_chains -> decompile -> decompile`
- (1 runs) `functions -> string_page -> decompile -> entry_role -> extract_chains -> classify_source -> decompile -> function_by_name -> decompile -> decompile`
- (1 runs) `functions -> string_page -> decompile -> entry_role -> extract_chains -> classify_source -> function_by_name -> decompile -> flow_chains`

