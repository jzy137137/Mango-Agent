# AC20 的 fwmap 完整流程测试（2026-12-17）

## 1. 测试命令

用三步接入里的统一验证命令，在 AC20 上完整跑一遍：

```powershell
python tools\verify_tool.py fwmap `
  --rootfs D:\chatgpt\ac20-reference\squashfs-root `
  --outdir runs\tool-verify\fwmap-ac20 `
  --marker bench\fwmap-ac20-tool-verification.json
```

它会：

```text
1. 直接运行 fwmap triage（--no-llm --no-verify）
2. 再通过 plugin.fwmap.triage 运行
3. 归一化后对比 stats/findings/conclusions/binaries
4. 一致才写 VERIFIED marker
```

## 2. 完整工具执行结果

```text
direct：386.8s
plugin：382.5s

binaries：2（bin/httpd、bin/wscd）
httpd：endpoints=33，chain_list=94，kept=39
wscd： endpoints=3，chain_list=72，kept=39
总 chains：166
总 kept：78
kept 链条去重后的函数：28
confirmed：0
unprotected：0
```

fwmap summary：

```text
2 个二进制、166 条候选链、保留 78 条。
CONFIRMED 仍需人工核对后才能叫漏洞。
```

说明：

```text
AC20 上 fwmap triage 能正常跑完
没有 M2/M3/LLM 错误
--no-llm、--no-verify 关闭 LLM 与 CVE 校验
```

## 3. 一致性结果

```text
verify fwmap
direct: findings=78 conclusions={kept:78, confirmed:0, chains:166, demoted:88}
plugin: findings=78 conclusions={kept:78, confirmed:0, chains:166, demoted:88}
match=True diffs=0
marker=bench/fwmap-ac20-tool-verification.json
VERIFIED=true
```

结论：

> **AC20 上，我们调用 plugin.fwmap.triage 的结果与直接运行 fwmap 的结果完全一致。**

## 4. 与 AC20 19 条真值对齐

脚本：

```powershell
python tools\eval_fwmap_truth.py `
  --truth bench\ac20-truth19.json `
  --report runs\tool-verify\fwmap-ac20\direct\report.json `
  --out bench\fwmap-ac20-truth-eval.json
```

结果：

```text
truth_total：19
any_chain：7（36.8%）
kept：5（26.3%）
confirmed：0
```

口径说明：

```text
kept 78 是链条数，不是函数数
去重后 kept 函数 28
其中 truth 函数 5
函数级 CVE 标签占比：5/28 = 17.9%
链级 truth 函数链：10/78 = 12.8%（仅参考）
```

命中 kept 的真值：

```text
GetParentControlInfo     memcpy/sprintf/sscanf/strcpy
setSchedWifi             sscanf/strcpy
formSetFirewallCfg       sprintf/strcpy
fromSetWifiGusetBasic    strcpy
saveParentControlInfo    printf/sprintf/sscanf/strcpy
```

有链但 demoted 的真值：

```text
setSmartPowerManagement  sscanf
fromSetRouteStatic       sscanf
```

其余 12 条：

```text
no_chain（fwmap 没有产出这些 truth 函数的链）
```

## 5. 和规则线/Agent local 对比

AC20 19 条真值：

| 路径 | 命中 | 召回 |
|---|---|---|
| 规则线 keep | 7/19 | 36.8% |
| Agent local attributed | 11/19 | 57.9% |
| Agent local strict | 7/19 | 36.8% |
| **fwmap 完整 triage kept** | **5/19** | **26.3%** |
| fwmap any chain | 7/19 | 36.8% |

对照 AC15 35 真值：

| 路径 | 命中 | 召回 |
|---|---|---|
| 规则线 keep | 32/35 | 91.4% |
| Agent local | 32/35 | 91.4% |
| fwmap 完整 triage kept | 23/35 | 65.7% |
| fwmap any chain | 29/35 | 82.9% |

说明：

```text
1. fwmap 完整 triage 的“自洽性”很好：
   我们调用与它独立运行结果完全一致
2. 但 fwmap 自身的 kept 召回在 AC15/AC20 都低于本地规则/Agent
3. AC20 上 fwmap 只有 33 个端点、94 条 httpd 链，
   很多 truth handler 没有进入链，是 fwmap M2/M3 覆盖问题
4. AC20 召回低不是固件缺文件；此前 check 的 etc_ro 警告是布局误报
```

## 6. 检查提示

AC20 rootfs 的 `fwmap check` 仍然只报：

```text
缺少目录 ['etc']
没找到 init 脚本
✓ 可以扫描，但注意上面的警告
```

但这次 triage 在原始 rootfs 上正常完成，没有因为该 warning 中止；
`etc_ro/webroot_ro` 的原因见 `docs/2026-12-17-ac20-rootfs-check.md`。

## 7. 结论

```text
1. AC20 上 fwmap 完整 triage 可以跑通，结果与直跑完全一致
2. fwmap 在 AC20 的 kept 召回是 5/19，低于规则线 7/19 和 Agent 11/19
3. fwmap 在 AC15 的 kept 召回是 23/35，也低于本地 32/35
4. 因此不能把 fwmap 完整结论直接当成“高召回”交付
5. 如果要提升 AC20，仍应优先改共享规则/分析层，而不是只依赖 fwmap 完整路径
6. 如果采用 fwmap 作为 external_report 主结论，需要接受它当前的召回到 5/19 水平
```

## 8. 限制

```text
1. 本次为 --no-llm --no-verify 的静态确定性结果
2. LLM 复核未启用（confirmed=0 与该设置一致）
3. 动态验证未运行
4. 只比较了 19 条 truth 的召回，没有 AC20 负样本精确率数据
5. 没有 AC20 原始镜像做字节级重解包对比
```

## 9. 产物

```text
bench/fwmap-ac20-tool-verification.json
bench/fwmap-ac20-truth-eval.json
bench/fwmap-ac20-plugin.json
bench/fwmap-ac20-reference.json
runs/tool-verify/fwmap-ac20/
runs/fwmap-triage/squashfs-root-20261217-210754/
docs/2026-12-17-ac20-fwmap-test.md
tools/verify_tool.py
tools/eval_fwmap_truth.py
```

测试：417 条通过。
