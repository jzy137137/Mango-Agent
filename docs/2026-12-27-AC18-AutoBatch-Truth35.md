# AC18 truth35 全自动批量（交叉使用 AC15 truth35）

日期：2026-12-27。

## 输入

- 固件：Tenda AC18 httpd（`/home/vboxuser/ac15-rootfs/bin/httpd-ac18`, armel）
- `data/service-profiles/tenda-ac18-httpd.json`：sha256 `addecb...`, host 192.168.0.1,
  port 80, bootstrap /main.html, timeout4, max_payloads5, sink bof/ci/fmt
- report union：dyn-full(30) + dyn-unmapped(5) + dyn-rulefix(1) = 36 个（35 个唯一函数，
  fromAdvSetMacMtuWan 的 queue function 是 sub_7343C），35 个 truth 中 32 个有 report
- truth 口径：data/truth-ac15.json 的 35 函数（旧 AC18 文档也用 AC15 truth 对照）

## 运行

auto_batch + --binary httpd-ac18 + --auto-endpoint + truth-ac15

- 第一次 36 report 完整批：各函数 auto-loop.json 生成 26 个后 1800s timeout
  （16 positive,10 no_positive）
- 只重跑剩余 10 个：全部 10 个 auto-loop.json 完成
  - 由于 VM 上的 `/home/vboxuser/mango-agent/data/truth-ac15.json` 路径不存在，最后 truth
    统计步骤报错导致 summary 未写；随后补上 truth 文件、从 36 个 auto-loop.json 重建
    combined-summary
- 合并结果（36 records，35 唯一函数）：
  - positive 22（全部是 truth）
  - no_positive 14（sub_7343C 重复1）
  - truth_tested 32
  - recall_on_tested_truth = **22/32 = 0.6875**
  - observed_hit_fraction_all_truth = 22/35 = 0.6286
  - truth_untested（无 report）：formquickindex, formsetsafewanwebman, fromwizardhandle

## 备注

- 旧 AC18 dyn-full summary v8 只有 8 个 positive；本次自动闭环为 22 个 truth positive
  （其中很多来自 coverage/guard field 流程的 automatic crash）
- 36 个 report 中只有 32 个是 truth-ac15 名单；formDLNAserver / formGetSysToolDDNS /
  fromAdvSetMacMtuWan / sub_7343C 不是 truth 口径内
- 第一次 timeout 后 resume 是人工操作，不是最终全自动模式；后续需要把 resume 收进
  auto_batch 的 checkpoint/续跑

证据：`docs/evidence/2026-12-27-ac18-autobatch/combined-summary.json`


## --resume 真实验证（Round 17）

把 resume 批的 10 个 auto-loop.json 补进第一次 timeout 的 36-report 工作目录，
再执行 `auto_batch ... --resume`：

- 36 records 全部 `resumed: true`（没有重跑）
- 0.1s 写出完整 batch-summary.json
- truth_tested=32, truth_positive=22, recall=0.6875
- 记录 function 来自 report；修复了 merge 时 fromAdvSetMacMtuWan 被 auto-loop
  返回的 function sub_7343C 去重/重复的问题

证据：`docs/evidence/2026-12-27-ac18-autobatch/batch-summary.json`
