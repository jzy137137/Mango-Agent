# 自动闭环缺口修复最终对照（AC15/20/18 之外）

日期：2026-12-27。Goal `goal-4f5135dd-a185-4dab-9c01-f575fe5e6ba4`（Round 3 完成）。

## 本轮修复前后

| 固件 | 修复前 | 修复后 | 修复内容 |
|---|---:|---:|---|
| D-Link DIR-816L 2.06.B01 | 3/6（native 3/5） | **5/6（native 5/5）** | child SIGSEGV strace 监控 + authenticationcgi 1200B recipe + Cookie 占位符替换 |
| D-Link M60 1.12.B01 | 无函数级 auto_loop truth | **3/3 = 100%** | DHMAPI 受保护 action auth flow + raw_dhmapi recipes + response_contains evidence + M60 csman/topology/mode 前置 |
| ASUS RT-AC68U | 无 truth（31 reports/keep0/queue0） | 无 truth，不计分 | 复核后当前不可测；不虚构 recall |
| ASUS RT-AX86U Pro | 无 truth（55 reports/keep0/queue0） | 无 truth，不计分 | 复核后当前不可测；不虚构 recall |
| Linksys LN1400 | 无 truth（无 ELF report） | 无 truth，不计分 | StopBlinkingNodeLed 仅 invalid_input / integer OK；无 marker/reachability |

既有其他已计分固件保持：Edimax 6/6、DIR-615 C2 report-backed 2/2（合计3/3）、M32 report-backed 2/2（合计3/3）、R32 3/3。

## 最终总账

- 6 个可计分固件旧 positive 24，综合确认 **23/24 = 95.8%**
- 其中 auto_loop/report-backed **21/22 = 95.5%**
- 唯一剩余漏报：DIR-816L `sub_40F700`（harness-assisted；需 pthread patch / 特殊运行状态）
- 无工具新增命中；无完整负例 truth → precision 不声称
- M60 3/3 含 2 个 response_contains 的 observation-confirmed 和 1 个 crash；是 M60-scoped harness 结果，不是通用黑盒

## 关键 commits

- `7fbb93c` — DIR-816L child SIGSEGV monitor + authcgi recipe + cookie placeholder fix → v13 5/6
- `9c10547` — DIR816L v13 总表更新
- `21b2509` — M60 DHMAPI auth flow / raw_dhmapi / response_contains / recipes → 3/3
- `65fd536` — M60 总表更新
- `8dd33cf` — 自动闭环缺口长计划

## 验证

- 最近全量：**624 passed / 4 skipped**
- DIR-816L v13 clean rcS 6 reports、无 no-listener，5 positives（elapsed 37.4s）
- M60 3 个函数各自 M60HarnessSession 成功（4B530/8A020 observation-confirmed，9AF70 crash）
- ASUS/LN1400 复核证据不变

## 仍未闭合（明确边界）

- DIR-816L `sub_40F700`：harness-assisted（pthread patch/runtime state），不强行算通用 auto_loop
- M60：需要 csman/TLV/topology/mode-memory 前置（harness），不是无状态黑盒触发
- ASUS/LN1400：无函数级 truth，需新的候选发现/truth 来源后才可计分

## 最简交付入口

在 VM 的仓库根目录：

```bash
sudo python3 -m mango.dynamic.case_runner cases/dir816l-206.json
python3 -m mango.dynamic.case_runner --list
```

- 每个 case 一个 `cases/<id>.json`，字段只有路径 + adapter 名称
- 只需看 stdout 的 固件 / 旧正例 / 实测正例 / 召回率 / 漏报 / 未测
- 结果写到 `runs/case-runs/<id>/case-result.json`
- 6 个 case 合计（auto_loop/report-backed）**21/22 = 95.5%**；
  历史 combined 3/3 的 scenario-only 数量在 evidence 里，不放进最简入口
- 老师不需要知道 csman/topology/mode patch/Cookie/DHMAPI；这些在 adapter 内部
