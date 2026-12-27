# 一条命令跑动态验证（给老师的最简入口）

在测试 VM 里，先进入仓库，然后选一个 case：

```bash
cd /home/vboxuser/mango-agent
sudo python3 -m mango.dynamic.case_runner cases/dir816l-206.json
```

也可以先看有哪些 case（不需要 root）：

```bash
python3 -m mango.dynamic.case_runner --list
```

## 老师只需要看这四行

```text
固件: D-Link DIR-816L 2.06.B01
旧正例: 6  实测正例: 5
召回率: 83.3%
漏报: sub_40F700
```

运行后会写：

- `runs/case-runs/<case-id>/case-result.json`
- `runs/case-runs/<case-id>/reports/<function>/dynamic.json`

## 6 个可计分 case

| case 文件 | 固件 | 预期 |
|---|---|---|
| `edimax-br6478ac-v2.json` | Edimax BR-6478AC V2 v1.23 | 6/6 = 100% |
| `dir816l-206.json` | D-Link DIR-816L 2.06.B01 | 5/6，native 5/5 |
| `dir615c2-303.json` | D-Link DIR-615 C2 3.03RUB21beta06 | report-backed 2/2；scenario-only truth 1 个显示为未测 |
| `m32-111b02.json` | D-Link M32 A1 1.11B02 | report-backed 2/2；scenario-only truth 1 个显示为未测 |
| `r32-110b02.json` | D-Link R32 1.10B02 | 3/3 |
| `m60-112b01.json` | D-Link M60 A1 1.12.B01 | 3/3（2 observation-confirmed + 1 crash） |

一键入口只计 auto_loop/report-backed：旧正例 22，实测正例 21，**95.5%**。DIR615 C2/M32 的额外 scenario 验证在历史 evidence 中，不放进最简入口。

## 为什么不需要老师配置 Linux

case JSON 里已经写好了：

- rootfs / httpd / reports / truth 在哪
- 使用哪个 adapter（普通 auto_batch、DIR816L rcS、M32/R32 harness、M60 harness）
- 前置条件（csman、topology、mode patch、Cookie、DHMAPI）由 adapter 自动准备和清理

不同固件的启动适配（例如 DIR816L 的 rcS、M60 的 csman/mode patch）是工具内部细节；
对使用者只有“选 case，跑一条命令，看结果”。

注意：当前 rootfs/report 路径是这台测试 VM 上的路径；换机器时改 case JSON 里的路径即可。
ASUS RT-AC68U/AX86U Pro、Linksys LN1400 没有可核验函数级 truth，**不在可计分 case 中**。

## 用 run_case 实测过的 case（本 VM，clean/reset 后）

- `cases/dir816l-206.json` → 5/6（native 5/5），124.4s（需要 clean reset；rcS 首次会有一小段启动时间）
- `cases/dir615c2-303.json` → report-backed 2/2，20.3s；scenario-only get_ping_app_stat 显示为未测
- `cases/m32-111b02.json` → report-backed 2/2，6.1s；scenario-only sub_423160 显示为未测
- `cases/r32-110b02.json` → 3/3，21.8s
- `cases/m60-112b01.json` → 3/3，23.2s

最省时间的演示可以选 M32（6秒）或 M60（23秒）。DIR816L 是 5/6 的故事案例。
退出这些 case 后清理动作会自动执行；如 DIR816L 连续失败/状态脏，重启 VM 再跑即可。

补充：Edimax 的旧 auto_batch 已验证 6/6（约 361.6s）；本次用 run_case 重跑在 600s timeout 内未跑完，演示建议先用上面 5 个已实测 case。
