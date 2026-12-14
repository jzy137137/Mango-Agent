# Agent 定向复核：cmdi 子集 4+5（2026-12-14）

## 目的

验证 `explore --seed` 让 agent 直接复核指定函数时，是否还能主动调用：

```text
extract_chains
classify_source
entry_role
```

并检查它能不能把 **cmdi 真值**和 **非 cmdi 真值 / 非真值**区分开。

这是一次**小样本 pilot**，不是 35 个 CVE 的完整召回/精确率评估。

## 类型过滤

`truth-ac15.json` 只有函数名，没有漏洞类型。  
这次用 NVD 的 Tenda AC15 描述生成：

```text
data/truth-ac15-types.json
```

按描述里是否出现 command injection / OS command / shell command 等关键词，
35 个真值里只有 **4 个 cmdi 函数**：

```text
formWriteFacMac    0x451a8
formSetSambaConf   0xa5528
formsetUsbUnload   0xa6890
formSetIptv        0xb04d4
```

其余大多是 stack/heap overflow。  
因此“真值函数”不等于“cmdi 真值函数”，不能拿全部 35 个直接算 cmdi 召回。

## 设置

```text
分支：agent/online-deepseek
二进制：AC15 httpd
SHA256：e9d1b92527c57f24d141fa10a7377237de66a9c4f9c1b83223adfa8f1f1db11d
分析方向：cmdi
每例预算：max_rounds=5 / max_tool_calls=12
```

每例命令形态：

```powershell
python agent.py explore <httpd> --focus cmdi --mode api `
  --seed <address> --max-rounds 5 --max-tools 12 `
  --task "只分析 seed 指定的函数 ...；最后给一个 finding"
```

## 结果

### cmdi 真值

| 函数 | 地址 | CVE | agent 状态 | 轮次/工具 |
|---|---|---|---|---|
| `formWriteFacMac` | `0x451a8` | CVE-2024-2812 | **`supported`** | 2 / 6 |
| `formSetSambaConf` | `0xa5528` | CVE-2024-2851 | **`supported`** | 2 / 7 |
| `formsetUsbUnload` | `0xa6890` | CVE-2026-24105 | **`supported`** | 2 / 7 |
| `formSetIptv` | `0xb04d4` | CVE-2026-24101 | **`supported`** | 5 / 12 |

四个 supported 都有共同证据形态：

```text
sub_2BA8C → request_getter
extract_chains → doSystemCmd
entry_role → handler
命令格式串包含 %s 外部参数
```

### overflow 真值对照

这些函数也在 35 个 CVE 真值里，但 NVD 描述是 overflow，不是 cmdi：

| 函数 | 地址 | 类型 | agent 状态 | 说明 |
|---|---|---|---|---|
| `formQuickIndex` | `0x4fef0` | overflow | `insufficient_evidence` | `doSystemCmd` 参数为固定字面量，未看到 cmdi 链 |
| `formSetClientState` | `0x6133c` | overflow | `insufficient_evidence` | 请求值进入 `sprintf` 栈缓冲，模型判为 bof；命令参数是常量 |
| `formWifiBasicSet` | `0x9135c` | overflow | `insufficient_evidence` | 请求参数可控，但本轮没有看到进入命令执行的路径 |

三个都没有被硬报成 cmdi。

### 非真值

| 函数 | 地址 | agent 状态 | 说明 |
|---|---|---|---|
| `formMfgTest` | `0x4478c` | `insufficient_evidence` | `doSystemCmd` 全是硬编码命令 |
| `formGetWanParameter` | `0x71b00` | `insufficient_evidence` | 唯一命令点是固定字符串 `"wan_surf &"` |
| `delay_restart_multiwan` | `0x502fc` | `insufficient_evidence` | 固定字符串，未见外部可控输入 |
| `formStartWifiWps` | `0x9c464` | `insufficient_evidence` | `action` 未静态证实进入命令拼接 |
| `formSetUsbPrint` | `0xa526c` | `insufficient_evidence` | 命令注入证据不足 |

## 汇总

```text
cmdi 真值：4 / 4 supported
overflow 真值对照：3 / 3 没有误报成 cmdi
非真值：0 / 5 supported
```

每例都实际调用了本地分析工具，轮次 2–5，工具数 6–12。

## 怎么解读

可以支持的结论：

- `--seed` 路径工作正常，agent 会围绕指定函数取证；
- 在 4 个 cmdi 真值上，agent 都主动调用了 `extract_chains` / `classify_source` / `entry_role`；
- 在 3 个 overflow 真值和 5 个非真值上，没有为了“命中 CVE 函数”硬报 cmdi；
- 4 个 supported 都能指出请求来源、链和 handler，而不是只看函数名。

不能支持的结论：

- 这不是 35 个 CVE 的召回率，只是 4 个 cmdi 真值 + 5 个非真值 + 3 个 overflow 对照；
- 每例只跑了一次，还没有重复运行稳定性；
- `supported` 仍然是静态风险假设，不是可利用证明；
- NVD 类型过滤依赖描述关键词，可能漏掉描述写法不同的 cmdi；
- 还没有统计延迟、token 成本和重复运行方差。

## 当前状态

```text
分支：agent/online-deepseek
测试：256 条通过
```

最近提交：

```text
474c801 docs: record seeded agent pilot results
8876f63 feat(agent): allow seeded exploration of target functions
2650506 feat(agent): page candidate queue and measure truth coverage
```

## 下一步

1. 把 4 个 cmdi 真值重复跑 2–3 次，统计稳定性；
2. 再扩到其他 cmdi 候选/非真值，避免只看 5 个负样本；
3. 跑 `review` / `batch` 的 agent 版本；
4. 最后再做 `auto` 和规则合流。
