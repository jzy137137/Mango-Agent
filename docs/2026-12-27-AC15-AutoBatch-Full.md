# AC15 truth35 全自动批量结果

日期：2026-12-27。

## 设置

从 truth35 的 35 个静态 report 复制 report-only 副本，逐函数运行：

```bash
python3 -m mango.dynamic.auto_batch <work>/reports --rootfs /home/vboxuser/ac15-rootfs \
  --truth .../data/truth-ac15.json --out <work>/batch-summary.json
```

auto_loop 自动起 cfmd、重跑 dynamic（从 report）、coverage feedback（guard/schema variants）。

## 结果

- 35 records：positive 11、no_positive 21、skipped_no_queue 3
  - skipped: formQuickIndex, formSetSafeWanWebMan, fromWizardHandle
- truth_tested=32
- truth_positive_functions（11）：
  addwifimacfilter, formexpanddlnafile, formsetcfm, formsetpptpuserlist,
  formsetspeedwan, formsetvirtualser, fromadvsetlanip, fromdhcplistclient,
  fromsetroutestatic, saveparentcontrolinfo, setsmartpowermanagement
- recall_on_tested_truth=0.3438；observed_hit_fraction_all_truth=0.3143
- 总耗时 1320.0s（测试环境时钟曾跳变，导致两个函数 elapsed_s 无效；
  之后改 auto_batch 用 time.monotonic() 防时钟回拨）

## 与旧 baseline 对比

旧 combined-30：17/30 positive；本次 11/32 positive → **低**。
丢失的 7 个旧 positive：form_fast_setting_wifi_set, formsetfirewallcfg,
formsetiptv, formwifibasicset, fromaddressnat, fromnatstaticsetting, fromsetsystime。
新增：saveparentcontrolinfo（dynamic_no_crash 但 coverage feedback positive，status 合并为 positive）。

## 已排除的假设

以为漏传 cmd/check 导致漏掉 command-injection payload，于是 auto_loop 自动生成：

- `cmd=touch /tmp/mango_auto_<function>`
- `check=/tmp/mango_auto_<function>`

重跑那 7 个 lost positive：242.3s，**0/7 positive**。所以 cmd/check 不是唯一原因。

## 证据

- `docs/evidence/2026-12-27-ac15-autobatch-full/batch-summary.json`
- `docs/evidence/2026-12-27-ac15-autobatch-lost7-rerun/batch-summary.json`

## 尚未解决

- 为何 7 个旧 positive 现在 no_positive：可能是旧动态跑用了不同 payload/环境/rootfs 状态。
- 也尚未对任意 truth 做跨固件（AC20/Tenda）批跑。


## 后续：sink_categories 扩展未找回 lost positives

AC15 profile dynamic_defaults 加入 sink_categories bof,ci,fmt 后，重跑这 7 个 lost positives：
- 7 records，834.7s
- `truth_positive_functions=[]`，仍 0/7 positive
- 其余 6 个是 bof，只有 formSetIptv 是 ci（doSystemCmd）

所以 sink category 过滤只救了 AC20 C0002，不是 AC15 lost positives 的主因。
证据：`docs/evidence/2026-12-27-ac15-lost7-sinkcats/batch-summary.json`。


## lost7 恢复（Round 11-12）

发现当前 truth35 report 的 endpoint 映射缺失（endpoint_for 返回 None）。旧
`static-to-dynamic-ac15-20261218` 的 report 有正确 endpoint 映射（如
fromSetSysTime `/goform/SetSysTimeCfg`、formSetFirewallCfg `/goform/SetFirewallCfg` 等）。

用旧 report 重跑这 7 个 lost positives：
- 7 records，233.4s
- **7/7 positive**（全部恢复）
- 合并后：full batch 11 + lost7 7 = 18 positive / 32 tested
- recall_on_tested_truth = **0.5625**（旧 baseline 17/30=0.5667；基本持平）
- 恢复全部 17 old positives + 新增 saveParentControlInfo
- 根因是 report endpoint 映射缺失，不是动态/变异退化

证据：`docs/evidence/2026-12-27-ac15-lost7-oldreports-recovered/`


## remaining14 auto_endpoint 重跑（Round 1）

对 14 个剩余 no_positive（其中 9 个 endpoint_for=None）重跑 auto_batch + auto_endpoint：
- 第一次 1200s timeout，checkpoint 保存 8 records，formWriteFacMac 已 positive
- 同目录 --resume 续跑剩余 6 个，786.7s 完成
- 新增 positive：formWriteFacMac、formSetPPTPServer
- AC15 合并：18 → **20/32 = 62.5%**，超过旧 17/30
- 证据：docs/evidence/2026-12-27-ac15-remaining14/
