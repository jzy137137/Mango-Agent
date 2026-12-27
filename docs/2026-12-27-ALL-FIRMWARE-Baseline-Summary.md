# AC15/AC20/AC18 之外固件：自动闭环总对照表

日期：2026-12-27。目标 Round 12 汇总。基线是各固件旧报告/旧动态/人工实验，口径不统一；**没有完整负例 truth，所有固件都不声称 precision**。

## 总表

| 固件 | 旧函数级 positive | auto_loop positive | recall | 漏报 | tool_only | 运行时间 | evidence / commit |
|---|---:|---:|---:|---|---:|---:|---|
| Edimax BR-6478AC V2 v1.23 | 6 | 6 | 6/6=100% | 0 | 0 | 361.6s | `docs/evidence/2026-12-27-edimax-autobatch-baseline/` / `778cf61` |
| D-Link DIR-816L 2.06.B01 | 6 (5 native +1 harness) | 3 | 3/6=50% (native 3/5=60%) | authcgi_main, scandir_main, sub_40F700 | 0 | 6.2s | `2026-12-27-dir816l-v11` / `8e26c45` |
| D-Link DIR-615 C2 3.03RUB21beta06 | 3 (2 report +1 scenario-only) | 2 | report 2/2=100%；合计 3/3 | 0 | 0 | 14.9s | `2026-12-27-dir615c2-autobatch` / `ebf061b` |
| D-Link M60 A1 1.12.B01 | 无函数级 truth | N/A | N/A | N/A | N/A | N/A | `2026-12-27-dlink-m60-scenario` / `fde8976` |
| D-Link M32 A1 1.11B02 | 3 (2 report +1 scenario-only) | 2 | report 2/2=100%；合计 3/3 | 0 | 0 | 未单独计时 | `2026-12-27-dlink-m32-autoloop` / `fcdf16a` |
| D-Link R32 1.10B02 | 3 | 3 | 3/3=100% | 0 | 0 | 未单独计时 | `2026-12-27-dlink-r32-autoloop` / `fc494b0` |
| ASUS RT-AC68U 3.0.0.4.386.52102 | 无函数级 truth（keep0/queue0） | N/A | N/A | N/A | N/A | N/A | `38e6fc1` / truth-gap 文档 |
| ASUS RT-AX86U Pro 3.0.0.6.102_37436 | 无函数级 truth（keep0/queue0） | N/A | N/A | N/A | N/A | N/A | `38e6fc1` / truth-gap 文档 |
| Linksys LN1400 1.0.14.216698 | 无函数级 truth（无 ELF report；仅 unit oracle） | N/A | N/A | N/A | N/A | N/A | `38e6fc1` / truth-gap 文档 |

## 聚合（只对有函数级 truth 的 5 个固件）

- 旧基线旧函数级 positive 总数 **21**，综合 confirmed **18/21 = 85.7%**
  - 其中 DIR615 C2 和 M32 的 third positive 是 scenario-only（不是 auto_loop report）。
- **auto_loop/report-backed**：旧基线 19，实际命中 **16/19 = 84.2%**
- 漏报合计：DIR-816L 的 authenticationcgi_main、scandir_main、sub_40F700（3）
- tool_only 新增：0
- precision：**全部不计算**（无完整负例标签）
- 基线是不同来源的 heterogeneous set，不是统一 prospective 样本；聚合不必过度解读。

## 无 truth 的固件（不编造 recall）

- **M60 1.12.B01**：旧 scenario 6 输出重跑一致；4 runtime-keeps 中 2 dynamic-hit +1 crash-confirmed +1 unreachable；CVE 2 reproduced。没有 report endpoints/function truth → 不计 recall。
- **ASUS RT-AC68U**：31 reports, chains41, keep0, review6, dynamic_queue0 → N/A
- **ASUS RT-AX86U Pro**：55 reports, chains58, keep0, review6, dynamic_queue0 → N/A
- **Linksys LN1400**：没有 ELF report set；StopBlinkingNodeLed 仅 delayTimer string→invalid_input, integer→OK；无 marker/reachability → N/A

## 主要未解决 gaps

- DIR816L：child SIGSEGV 检测（scandir）、authenticationcgi_main endpoint/recipe、sub_40F700 harness
- M60：scenario-only、无 report endpoints；需造 endpoint/state profile 才能进入 auto_loop truth 对照
- ASUS/LN1400：没有足够静态候选/函数级 truth；review 不应当正例
