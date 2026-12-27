# AC20 truth19 全自动批量结果

日期：2026-12-27。

从 AC20 truth19 v7 的 19 个 report 复制 report-only，用同一 auto_batch（auto_endpoint 开启）：

- 19 records：positive 9、no_positive 2、skipped_no_queue 8
- truth_tested=11（有 dynamic_queue 的 11 个）
- truth_positive_functions（9）：
  formsetfirewallcfg, formsetpptpserver, formsetpptpuserlist,
  fromsetroutestatic, fromsetsystime, fromsetwifigusetbasic,
  getparentcontrolinfo, setschedwifi, setsmartpowermanagement
- no_positive（2）：form_fast_setting_wifi_set, saveParentControlInfo
- skipped_no_queue（8）：formsetreboottimer, fromadvsetmacmtuwan,
  fromsetwirelessrepeat, save_virtualser_data, set_qosmib_list,
  sub_46a2ac, sub_48e628, tendatelnet
- recall_on_tested_truth = 9/11 = **0.8182**
- observed_hit_fraction_all_truth = 9/19 = 0.4737
- elapsed_s=183.4

备注：8 个 truth 函数没有 dynamic_queue（静态分析未给出可验证链），没有被算进
truth_tested，不能当作 no_crash；`data/truth-ac20.json` 是从 v7 19 个 report 的
函数名生成的真值白名单。

证据：`docs/evidence/2026-12-27-ac20-autobatch-v7/`
