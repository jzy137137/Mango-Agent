# Dynamic truth evaluation

- truth functions: 35
- truth functions with dynamic results: 30
- untested truth functions: formquickindex, formsetqosband, formsetsafewanwebman, formwifiwpsstart, fromwizardhandle
- tested functions: 30
- dynamic positive truth functions: 17
- dynamic confirmed truth functions: 1
- dynamic crash truth functions: 16
- verdicts: {"dynamic_crash": 23, "dynamic_confirmed": 2, "dynamic_no_crash": 19}
- recall on tested truth: 0.5667
- observed hit fraction of all truth: 0.4857
- precision: None (truth-ac15 has no negative labels and no chain-level ground truth)
- accuracy: None (no true-negative labels; no defined negatives in this evaluation)

Positive truth functions: addwifimacfilter, form_fast_setting_wifi_set, formexpanddlnafile, formsetcfm, formsetfirewallcfg, formsetiptv, formsetpptpuserlist, formsetspeedwan, formsetvirtualser, formwifibasicset, fromaddressnat, fromadvsetlanip, fromdhcplistclient, fromnatstaticsetting, fromsetroutestatic, fromsetsystime, setsmartpowermanagement

This is not a blind precision/recall benchmark: the tested set contains
truth positive functions selected upstream and no negative controls.
