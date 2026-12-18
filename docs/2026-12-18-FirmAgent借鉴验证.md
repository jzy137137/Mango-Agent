# FirmAgent 借鉴验证（2026-12-18）

参考 FirmAgent (NDSS 2026) 的静态提示和运行时反馈思路，在 Mango 的动态验证中加入
请求可达性证据、静态 payload 字典全集扩展和可选的 LLM PoC 候选验证。没有改变静态
规则判定或 Agent 主循环；完整 AC15 运行数据与截图保存在本地 `runs/`，本目录只
提交汇总 JSON。

## 请求可达性（gdb 断点）

- `mango/dynamic/dynamic_reachability.py` / `agent.py reachability` 用 qemu-user 的 gdb stub 在
  静态报告的 handler、source 输入点和可选 sink wrapper 地址设断点。
- AC15：15 个 Study、18 条链、47 个请求；47 个探针成功，**18/18 条链到达 handler
  和 source getter**。原先的 `dynamic_no_crash` 不是请求没进入 handler 造成的。
- 只有 2 条链有 sink wrapper 静态地址（`formSetIptv` 的 dynamic_confirmed 链），
  断点未命中；其余 16 条没有地址。因此它只是诊断，不证明污点到达 sink，也不参与
  verdict。
- 汇总：[reachability-all-summary.json](evidence/2026-12-18-firmagent/reachability-all-summary.json)。

## 静态模板字典扩展

旧版 `--max-payloads` 默认 3 截断了内置 BOF（5 个）和命令注入（6 个）模板。默认
改为 6 后，11 条原 `dynamic_no_crash` 链的副本中有 2 条升级为 `dynamic_crash`：

| 函数 | 参数 | 新崩溃载荷 | BOF 阈值 |
|---|---|---:|---:|
| `formSetFirewallCfg` | `firewallEn` | 2048 B | 1859（1855–1859） |
| `formWifiBasicSet` 链 3 | `security_5g` | 1024 B | 156（152–156） |

扩展后合计 `dynamic_confirmed=2`、`dynamic_crash=7`、`dynamic_no_crash=9`、
`dynamic_unverified=0`。原 baseline 保留，新结果在本地 `results/mutation-probe/`。
汇总：[mutation-probe-summary.json](evidence/2026-12-18-firmagent/mutation-probe-summary.json)、
[expanded-crash-plan-summary.json](evidence/2026-12-18-firmagent/expanded-crash-plan-summary.json)。

## 可选 LLM PoC 候选

`mango/dynamic/dynamic_poc_assist.py` / `agent.py poc-assist` 只对 no_crash/unverified 链调用
已配置模型，要求有界数量的 JSON 候选；字段白名单、长度、重复项都做校验，拒绝项
记录在 `rejected`。`--verify` 才用隔离服务真实执行，结果写到独立的
`poc-assist.json/md` 和 `report.json` 的 `poc_assist` 摘要，**不改 `dynamic.json`
链级 verdict**。

live `deepseek-chat` 小样本（3 条原 no_crash 链）：7 个有效候选，全部经 VM 验证为
no-crash，0 个新阳性，见
[live-summary.json](evidence/2026-12-18-firmagent/poc-assist-live-summary.json)。
另用 fake-chat 候选验证执行器路径：2048B `firewallEn` 得到 `crash / SIGSEGV /
exit -11`，且 `dynamic.json` 与 baseline 字节一致。

## 验证

- `python -X utf8 -m unittest discover -s tests -p "test_*.py"`：292 tests OK（2 skipped）。
- 新增测试：`tests/test_dynamic_reachability.py`、`tests/test_dynamic_poc_assist.py`，并扩展
  `tests/test_dynamic_report.py` 覆盖可达性和 PoC 候选章节。
- 未做：通用覆盖反馈 fuzzer；没有在本次开启 `--offset` 精确偏移。
