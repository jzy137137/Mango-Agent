# Agent 定向复核小样本（2026-12-14）

## 目的

验证 `explore --seed` 让 agent 直接复核指定函数时，是否还能主动调用：

```text
extract_chains
classify_source
entry_role
```

并观察结论是否和函数本身的证据一致。

这是一次**小样本 pilot**，不是 35 个 CVE 的召回/精确率评估。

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

| 函数 | 地址 | 真值列表 | agent 状态 | 说明 |
|---|---|---|---|---|
| `formQuickIndex` | `0x4fef0` | 是 | `insufficient_evidence` | 请求值进入 `SetValue`；`doSystemCmd` 参数是固定字面量，未看到 cmdi 链 |
| `formSetClientState` | `0x6133c` | 是 | `insufficient_evidence` | 请求值进入 `sprintf` 栈缓冲，模型判断为 bof 类；`doSystemCmd` 参数为常量，cmdi 不支持 |
| `formSetSambaConf` | `0xa5528` | 是 | **`supported`** | `sub_2BA8C` 是 `request_getter`；`usbName` 请求值进入 `doSystemCmd` 的 `%s`，有链，handler 可达 |
| `formsetUsbUnload` | `0xa6890` | 是 | **`supported`** | `deviceName` 请求值未经校验进入 `doSystemCmd` 格式串，有链，handler 可达 |
| `formMfgTest` | `0x4478c` | 否 | `insufficient_evidence` | `doSystemCmd` 全是硬编码字符串，没有可控拼接 |
| `formGetWanParameter` | `0x71b00` | 否 | `insufficient_evidence` | 唯一直接命令点是固定字符串 `"wan_surf &"`；其余是配置/未知来源 |

汇总：

```text
4 个真值函数：2 个 supported，2 个 insufficient
2 个非真值函数：0 个 supported，2 个 insufficient
```

每例都实际调用了本地分析工具，轮次 2–4，工具数 6–9。

## 怎么解读

### 可以支持的结论

- `--seed` 路径工作正常，agent 会围绕指定函数取证，不会完全跑偏；
- 两个 supported 都同时具备：
  ```text
  request_getter 来源
  extract_chains 链
  entry_role = handler
  doSystemCmd 的 %s 拼接
  ```
- 两个非真值样例都没有被误报为 supported；
- `formSetClientState` 被识别为 bof 而不是 cmdi，没有为了“命中 CVE 函数”强行报命令注入。

### 不能支持的结论

- 这不是 35 个 CVE 的召回率；
- `truth-ac15.json` 只有函数名，没有漏洞类型；真值函数不一定都是 cmdi；
- 4 + 2 的样本太小，不能证明精确率；
- 还没有统计延迟、token 成本和重复运行稳定性。

## 一个额外样例

之前 `formWriteFacMac @ 0x451a8` 也由 agent 判成 supported，它同样在 35 个 CVE 真值里：

```text
formwritefacmac → CVE-2024-2812
```

## 下一步

1. 把真值按 CVE 类型过滤，先做“cmdi 真值子集”；
2. 扩到 5 个 cmdi 真值 + 5 个非真值，重复 2–3 次看稳定性；
3. 再跑 `review` / `batch` 的 agent 版本；
4. 最后再接 `auto` 和规则合流。
