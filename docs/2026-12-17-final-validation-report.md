# 最终静态收尾验证报告（2026-12-17）

## 1. 范围

本轮补 AC20 规则/Agent 验证，并准备 D-Link 与 AC15 稳定性 spot-check。

```text
IDA 当前：AC20 httpd
D-Link：待切 IDA
AC15 稳定性：待切 IDA
```

## 2. AC20 规则线

运行：

```powershell
python -X utf8 bench\study_benchmark.py `
  --binary D:\chatgpt\ac20-reference\squashfs-root\bin\httpd `
  --entries bench\entries-ac20-truth19.json `
  --max-tools 24 --max-questions 8 --depth 2 `
  --out runs\study-bench\ac20-truth19-regression
```

结果：

```text
19 entries completed
keep 7
review 1
demoted 2
unresolved 9
```

真值 keep：**7/19（36.8%）**

非 keep：

```text
formSetPPTPServer        unresolved
form_fast_setting_wifi_set unresolved
fromSetWirelessRepeat    review（3 keep / 2 review / 1 demoted）
formSetPPTPUserList      unresolved
formSetRebootTimer       demoted
fromSetSysTime           unresolved
sub_46A2AC               unresolved
set_qosMib_list          unresolved
save_virtualser_data     unresolved
sub_48E628               unresolved
TendaTelnet              unresolved
fromAdvSetMacMtuWan      demoted
```

说明 AC20 规则线明显弱于 AC15（AC15 32/35），大量函数无链或 unresolved。
摘要：`bench/ac20-truth19-rule-summary.json`

## 3. AC20 Agent local

样本：

```text
19 CVE 真值
2 个带标签负样本（formGetWanParameter、formStartWifiWps）
8 个 non_truth（未证明安全，不计误报）
```

结果：

```text
真值 strict（finding 地址等于 truth 地址）：7/19
真值 attributed（含 helper 归属到 handler）：11/19（57.9%）
带标签负样本 supported：0/2
non_truth supported：1/8（form_fast_setting_internet_set，未证明安全，不能算误报）
```

attributed 命中的 11 个：

```text
GetParentControlInfo
setSchedWifi
setSmartPowerManagement
fromSetRouteStatic
formSetFirewallCfg
fromSetWifiGusetBasic
saveParentControlInfo
sub_46A2AC        → finding 在 handler formSetMacFilterCfg（0x468f10）
set_qosMib_list   → finding 在 0x4a72b4，summary 指向 set_qosMib_list
save_virtualser_data → finding 0x481b1c，summary 指向 save_virtualser_data
sub_48E628        → finding 在 handler fromSetIpMacBind（0x48ea68）
```

未命中 8 个：

```text
formSetPPTPServer        insufficient
form_fast_setting_wifi_set insufficient
fromSetWirelessRepeat    insufficient
formSetPPTPUserList      insufficient
formSetRebootTimer       contradicted
fromSetSysTime           insufficient
TendaTelnet              insufficient
fromAdvSetMacMtuWan      insufficient
```

耗时 9.28–37.6 秒；工具 5–23 次；轮次 2–10。

注意：strict 地址匹配只有 7/19，是因为 AC20 真值包含 helper 级 CVE 函数，
strict guard 要求 finding 落在 handler；所以需要看 attributed 指标。
汇总：`bench/agent-eval-ac20-local-summary.json`

## 4. AC20 Agent loop

4 个样本：

```text
GetParentControlInfo   supported     3 rounds / 9 tools / 139.19s
formSetPPTPServer      insufficient  2 rounds / 7 tools / 128.66s
form_fast_setting_wifi_set insufficient 4 rounds / 12 tools / 137.40s
formGetWanParameter    insufficient  2 rounds / 7 tools / 139.00s
```

```text
complete 调用：4/4
正样本 supported：1/3
负样本 supported：0/1
```

## 5. 解读

```text
1. AC20 比 AC15 难很多：
   规则线只有 7/19 keep；
   Agent attributed 11/19，仍只有 57.9%。
2. Agent 比规则线多识别 4 个，主要靠 handler/helper 归属和本地链。
3. 但 AC20 上还不能算高召回；大量真值是 unresolved/无链。
4. loop 在 AC20 上 1/3，继续低于 local，与 AC15 结论一致。
5. 这说明“高召回”在 AC15 上成立，但不能直接推广到 AC20/跨架构。
```

## 6. 仍需完成

```text
1. D-Link 规则/Agent（需要 IDA 切到 D-Link httpd）
2. AC15 稳定性 spot-check（需要 IDA 切回 AC15）
3. 更新最终验收表与文档并推送
```

## 7. 产物

```text
bench/entries-ac20-truth19.json
bench/ac20-truth19.json
bench/ac20-truth19-rule-summary.json
bench/agent-eval-ac20.json
bench/agent-eval-ac20-local-results.json
bench/agent-eval-ac20-local-summary.json
bench/agent-eval-ac20-loop-results.json
runs/study-bench/ac20-truth19-regression/
runs/agent-eval-ac20-local/
runs/agent-eval-ac20-loop/
```
