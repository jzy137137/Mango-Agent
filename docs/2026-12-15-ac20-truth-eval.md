# AC20 CVE 真值/负样本首轮评估（2026-12-15）

## 数据来源

AC20 二进制：

```text
D:\chatgpt\ac20-reference\squashfs-root\bin\httpd
version：V16.03.08.12（二进制内字符串）
sha256：6887f4676af57e8eb74d289d4e1e3d256a615d3ff03bd6bc25b8fa765eb98af7
```

CVE 来源：

```text
D:\chatgpt\mango-agent\data\nvd.sqlite3
离线 NVD，筛选 description 同时包含 Tenda + AC20
共 20 条 AC20 CVE
```

映射方式：

```text
优先使用 NVD 明确点名的函数（如 formSetPPTPUserList、sub_46A2AC）
否则用 AC20 的 formDefineTendDa 注册表把 /goform/<route> 映射到 handler
```

结果：

```text
20 条 AC20 CVE
  CVE-2025-9091：/etc_ro/shadow 硬编码凭据，非函数级漏洞 → 排除
  其余 19 条 → 19 个函数级真值
  CVE-2025-9791 → fromAdvSetMacMtuWan @ 0x44deec（单独补跑）
```

## 评估配置

```text
balanced + escalation
workers：6（CVE-2025-9791 单独 1 个）
strict supported guard：开启
```

负样本：

```text
2 个 AC20 共享现有负样本
  formGetWanParameter
  formStartWifiWps
8 个 AC20 非真值候选（non_truth，非人工确认安全）
  main
  sub_433BE4
  websLaunchCgiProc
  form_fast_setting_pppoe_get
  sub_440DCC
  form_fast_setting_internet_set
  sub_442DF4
  sub_447160
```

## 结果

```text
AC20 CVE 真值：
  supported：10/19（52.6%）
  insufficient：9/19
  contradicted：0

  分类：
    overflow：10/18 supported
    cmdi：0/1 supported

负样本：
  supported：0/10
  insufficient：9/10
  contradicted：1/10
```

支持的 10 个 CVE 函数：

```text
GetParentControlInfo          CVE-2025-10120
formSetRebootTimer            CVE-2025-14655
setSchedWifi                  CVE-2025-14656
setSmartPowerManagement       CVE-2025-15356
fromSetRouteStatic            CVE-2025-8131
formSetFirewallCfg            CVE-2025-8810
fromSetWifiGusetBasic         CVE-2025-8939
saveParentControlInfo         CVE-2025-8940
fromSetSysTime                CVE-2025-8160
set_qosMib_list               CVE-2025-9087
```

未支持 9 个：

```text
fromSetWirelessRepeat         CVE-2025-13258
formSetPPTPServer             CVE-2025-10815
formSetPPTPUserList           CVE-2025-14654
form_fast_setting_wifi_set    CVE-2025-11385
TendaTelnet                   CVE-2025-9090
sub_46A2AC                    CVE-2025-9046
save_virtualser_data          CVE-2025-9088
sub_48E628                    CVE-2025-9089
fromAdvSetMacMtuWan           CVE-2025-9791
```

## 结果解读

### 1. 有 5 个漏报是 helper / 链定位问题

```text
sub_46A2AC → formSetMacFilterCfg 的 handler_callee
save_virtualser_data → 可能的 helper
sub_48E628 → fromSetIpMacBind 的 helper
TendaTelnet → websGetVar 是 config_api、extract_chains=0
formSetPPTPServer / formSetPPTPUserList → 链引擎未返回链
```

strict guard 要求：

```text
handler + extract_chains 链 + request source
```

这些 CVE 的 NVD 阈值是 helper/深层调用，所以当前严格口径会漏。

### 2. 部分漏报可能是 AC20 版本差异或 CVE 映射误差

```text
AC20 是 16.03.08.12；
部分 NVD 条目写 up to 16.03.08.05 或 16.03.08.12；
NVD 描述里函数名可能是 strcpy/sscanf/未知函数，
只能通过 endpoint 映射到 handler；
所以当前 10/19 是一个保守的初始值。
```

### 3. 负样本 0/10

```text
2 个现有负样本 0 supported
8 个 non_truth 0 supported（1 contradicted，7 insufficient）
```

但 8 个 non_truth 不是人工确认安全函数，不能直接当作严格 precision。

## 与 AC15 的关系

```text
AC15：35 个 NVD 真值，33/35 supported（94.3%）
AC20：19 个 NVD 真值，10/19 supported（52.6%）
```

不能直接比较：

```text
AC15 的 35 个真值都是历史 NVD 点名的函数，且经过多轮调参；
AC20 是新的 NVD 条目集，函数级/helper 映射、版本适用性都还要人工确认；
AC20 是三阶段里第一次真值评估，不是同一套标签。
```

当前能说的：

> **AC20 自己的 NVD AC20 CVE 首轮函数级召回为 10/19，负样本 0/10 supported；但真值映射和 CVE 版本适用性尚未人工确认，不能当作最终准确率。**

## 文件

```text
data/ac20-cve-truth.json
data/ac20-negative-cases.json
data/ac20-eval-cases.json
runs/agent-ac20-cve-validation-19.json
runs/agent-ac20-cve-validation.json
runs/agent-ac20-cve9791.json
```

## 下一步

```text
1. 人工确认 19 条 CVE 在 AC20 16.03.08.12 的适用性
2. 复核 helper CVE：以 handler 级真值重跑
3. 对 9 个漏报逐个看 chain / entry_role
4. 扩充 AC20 负样本并人工确认
5. 再找非腾达固件
```
