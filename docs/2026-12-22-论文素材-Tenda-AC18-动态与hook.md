# 论文素材：Tenda AC18 动态验证与 runtime hook

日期：2026-12-22。对象：Tenda AC18 V15.03.05.19(6318) 的 `httpd`
（SHA-256 `addecb1e2d5e7befe200b75d925c52d84f3d60db5f18c1071136648e0f70d388`）。

## 1. 一句话结论

Tenda AC18 的 333 个静态候选全部完成，初始得到 34 个 keep 函数；按 AC15 的
35 个 CVE truth 函数对照得到 **32/35**、keep 精度 **32/34**。随后对 keep
函数的 `dynamic_queue` 做动态验证。后来修复 CVE-2026-154141 和
CVE-2026-154140 静态漏报后，keep 增加到 36 个，目前覆盖 **36/36 个函数、
60/60 条 queue**，首轮动态链结论是 **1 条 `dynamic_confirmed`、12 条
`dynamic_crash`、47 条
`dynamic_no_crash`**。

## 2. 静态阶段数据（可做表格）

- 候选：overflow 294 + cmdi 72，去重 **333**
- 结果：keep 34、review 72、demoted 66、filtered 11、unresolved 150
- 链：总 1807、keep 198（该数是 `keep_count` 汇总；最终 keep 函数的链级 keep 为 140）
- 引擎：statement 272 / hybrid 61
- AC15 truth 35：keep 32、demoted 2、unresolved 1
- keep 精度：32/34 = 94.1%；CVE 召回：32/35 = 91.4%

## 3. 动态环境（方法描述）

- 用 prepared rootfs：`/home/vboxuser/ac15-rootfs`，内部运行 AC18 的
  `/bin/httpd-ac18`（原版 hash 同上）
- `cfmd` + `LD_PRELOAD=/lib/libnvram_shim.so`
- 虚拟网卡 `br0` 设置 192.168.0.1，bootstrap `/main.html`
- Mango 动态参数：`--host 192.168.0.1 --bootstrap /main.html --timeout 4
  --max-payloads 5 --no-retry`

## 4. 动态结果（可做结果表/图）

- 初始 34 个 keep 函数（含 2 个通过本地 hook 可达函数）加上规则修复新增的
  `formGetSysToolDDNS`、`formGetPortStatus` = 36 个函数；60 条 dynamic_queue 全测
  - dynamic_confirmed：1（`formSetIptv` chain 0，list → doSystemCmd）
- dynamic_crash：12 条链，分属 8 个函数
    - formExpandDlnaFile chain 0/5（filePath → sprintf）
    - formWifiWpsOOB chain 3（index → sprintf）
    - fromAdvSetLanip chain 19（lanMask → strcpy）
    - GetParentControlInfo chain 0/1（mac → strcpy/fprintf）
    - setSmartPowerManagement chain 1/2（time → sprintf）
    - sub_7343C chain 0（wanMTU → strcpy，intermittent）
    - formGetSysToolDDNS chain 1/2（adv.ddns1.type/user → GetValue，pre-request）
    - formGetPortStatus chain 0（wan.ipv6.en → GetValue，pre-request）
  - dynamic_no_crash：47 条链
- 所有 35 个 control 均 no-crash，env_broken=false

Crash 重复确认（`crash-confirm --repeats 3`）：12 条 crash 链中 10 条可重复；
`formWifiWpsOOB` chain 3 初次 crash 但重复 3 次均未复现（unreproducible）；
`sub_7343C` chain 0 在 hook 重跑后 3 次中 crash 2 次（intermittent_crash）；
`formGetSysToolDDNS` chain 1/2 与 `formGetPortStatus` chain 0 带 pre-request
各 3/3 可重复。
证据见 `tenda_ac18_crash_confirm_summary.json` 与 `crash_confirm/`。

规则修复新增的 `formGetSysToolDDNS` 有 2 条 dynamic_queue
（`adv.ddns1.type`、`adv.ddns1.user`）。经 gdb 确认 endpoint 是
`/goform/GetDDNSCfg`：

- 初始单请求 fuzz 两种 payload 各 2 个，均为 dynamic_no_crash
- 新通用 `--pre-request-file` 允许在每条请求前先 `POST /goform/setcfm`，
  用 `{{source_param}}` 当前配置键写 `{{value}}`；启用后两条 queue 的
  64B payload 都触发 SIGSEGV，crash-confirm 3/3 可重复
- 这是“配置写入 → 后续请求触发”多步动态能力的首个真实验证

另外手工补做了 CVE-2026-154141 的跨请求复现：先
`POST /goform/setcfm` 写入 `adv.ddns1.pwd=600×A`，再 `GET
/goform/GetDDNSCfg`，连续 3 次都是后一步 SIGSEGV；`value0=0` 对照两步
都 no-crash。它不属于自动 dynamic_queue 的统计，进一步印证了
规则修复找出的 CVE 路径。

### 接着从 NVD 审计发现第二个同型 CVE：CVE-2026-154140

用 NVD keywordSearch=`Tenda AC18` 的 125 条记录对 333 个函数名匹配，66 条
CVE 命中 37 个候选函数，其中 10 条 / 7 个函数 baseline 不是 keep。逐条看
最高优先的 `CVE-2026-154140`：`formGetPortStatus` 的 `GetValue("wan.ipv6.en",
nptr[256])`，和 154141 完全同型；只是 profile 的 writable key 没列
`wan.ipv6.en`。加入后定向重跑（只影响三个提到该 key 的候选），
`formGetPortStatus` review→keep（keep 1 / review 59 / demoted 1），其它
两个候选决策不变；因此 keep 35→36、review 71→70、queue 59→60。

`formGetPortStatus` 的 endpoint 是 `/goform/getPortStatus`（gdb hit 1）；
自动 queue 加上 pre-request 后 64/200/512B no-crash、1024B SIGSEGV，
crash-confirm 3/3 reproducible。动态总合计随之变为 1 confirmed、12 crash、
47 no-crash；重复确认后 10 reproducible、1 unreproducible、1 intermittent。

审计同时修正了 `sub_7343C` 的“新候选”说法：它对应
`fromAdvSetMacMtuWan` 的 CVE-2025-60660..60663（mac/cloneType/wanSpeed/
wanMTU），是同一家族的子函数路径。剩余 9 条 CVE / 6 个函数的漏报和详细
列表见 `docs/2026-12-23-AC18已知CVE漏报审计-154140.md`。

## 5. 动态端点的两个发现

### 注册名不等于函数名

通过 IDA 反编译 handler 注册函数 `sub_42210` 才找到：

- `formDLNAserver` 的注册名是 `SetDlnaCfg` → `/goform/SetDlnaCfg`
- `formSetQosBand` 的注册名是 `SetNetControlList` → `/goform/SetNetControlList`

这两个 endpoint 经 gdb handler 断点确认命中，然后动态运行都是 no-crash。之前
按函数名猜的 `/goform/DLNAserver`、`/goform/SetQosBand` 都是错的，可作为论文里
“endpoint 解析不能只靠命名启发式”的例子。

### 同名注册覆盖与二进制 hook

`WifiWpsStart` 这个注册名被调用了两次：先 `formWifiWpsStart`，后
`formStartWifiWps`；`sub_1FCF0` 遇到重复 key 时用后注册的 handler 覆盖原记录。
所以 HTTP 请求 `/goform/WifiWpsStart` 到不了原目标 `formWifiWpsStart`。

本地 hook 做法：

- 复制原 httpd 为 `httpd-hook-wps`
  （SHA-256 `f1f1de526455063d25cb8e19077edf5c681d53b1c75b304a9a0bab9c2fdf50d2`）
- 只改 file offset `0x35f8` 的 4 字节指针：
  `0x009C2BC (formStartWifiWps) → 0x009A42C (formWifiWpsStart)`
- gdb 复核：hook 前 handler 命中 0；hook 后每个请求 handler 命中 1
- 用 hook 版重跑 `formWifiWpsStart` 的 5 个 payload，结果 dynamic_no_crash，并
  因 handler 已确认可达，计入动态覆盖

这可以写成一个可复现的案例：**从静态注册表发现同名覆盖，再通过最小二进制
hook 恢复目标路径，最后用 gdb handler 计数证明 hook 生效。**

## 6. sub_7343C 与 wans.flag loop hook（最后 2 条 queue）

`sub_7343C` 不是注册 handler，而是 `fromAdvSetMacMtuWan` 的子函数；后者在
`wans.flag` 非 0 时循环调用它。把 `sub_7343C` 的 request endpoint 映射到
父路由 `/goform/AdvSetMacMtuWan` 后，响应 `{"errCode":0}` 确认进入父函数，
但其循环次数来自 `atoi(GetValue("wans.flag"))`；仅写 `wans.flag=2` 并重启
cfmd 后，gdb 对 `sub_7343C` 的 handler 命中仍为 0。

第二个二进制 hook（`httpd-hook-wan`，SHA-256
`969872fec38dbd0787a88b29e7e620b1f823336613f505b5706300c907475c7f`）：

- 在 file offset `0x6c5b4`（VA `0x745b4`）把 `BL atoi` 换成 `MOV R0,#2`
- 让 `v10 = atoi(...)` 被强制为 2，因此进入 `sub_7343C` 的两次循环
- hook 后 gdb：2/2 条链、10/10 行都命中 `sub_7343C` handler（1/请求）
- 2 条 queue / 10 请求结果 `dynamic_no_crash`，现在计入

后续 `--verify-hook` 复测时 `sub_7343C` 出现新结果：`wanMTU=512B` 触发
SIGSEGV，repeat=3 中 2 次 crash，记为 intermittent_crash。进一步去掉 hook，
改用原版 httpd 和两步请求也能复现：`setcfm` 写 `wans.flag=2` 后
`AdvSetMacMtuWan` 发 512B 的 `wanMTU`，3 轮中 2 轮 SIGSEGV；`wans.flag=0`
控件 3 轮均 no-crash。NVD 审计又发现这其实不是全新漏洞：`fromAdvSetMacMtuWan`
有 CVE-2025-60660..60663（参数 mac/cloneType/wanSpeed/wanMTU），而
`sub_7343C` 正是父函数的 helper，链上的 source 参数完全对应。因此改为
“已知 CVE 家族的 helper 路径”，不是新候选。

最终 60/60 中，`formWifiWpsStart` 和 `sub_7343C` 最初是在上述两个最小 hook
版 `httpd` 下跑出的；其余 34 个函数是原版 AC18 `httpd`。论文里必须注明
这个区别，不能把所有结果说成“原版零修改配置”。

## 7. 证据索引

- 静态：`docs/evidence/2026-12-21-tenda-ac18-15030519/`
- 动态：`docs/evidence/2026-12-22-tenda-ac18-dynamic-full/`
  - summary: `tenda_ac18_dynamic_full_summary.json`
  - 36 份 dynamic.json: `dynamic_json/`
  - hook 证据: `tenda_ac18_hook_wps.json`、`hook_reachability_formWifiWpsStart.json`、
    `tenda_ac18_hook_wan.json`、`hook_reachability_sub_7343C.json`
  - 运行日志: `tenda_ac18_dynamic_full_run.log`
- 详细测试记录：`docs/2026-12-21-Tenda-AC18-15.03.05.19-测试记录.md`

## 8. 论文可用的记录模板（后续每次测试）

1. 日期 / 固件型号与版本 / 文件 SHA-256
2. 测试目的与假设
3. 输入（候选数、truth 清单）与工具配置
4. 方法：静态 / 动态 / hook / 环境准备
5. 结果表：keep、review、confirmed、crash、no-crash、unverified
6. 失败/异常及根因
7. 证据文件路径与 commit
8. 可直接引用的图和一句话结论

## 9. hook 的工具化

两个 AC18 hook 已从临时手工 patch 固化成 `hooks/*.json` 配置，并通过
`agent.py dyn ... --hook-file hooks/xxx.json` 运行。工具会校验原二进制
SHA-256 和每条 patch 的 `expect` 字节，再生成 `runtime_hook/` 下的 hooked
副本；`dynamic.json` 会记录原 hash、hooked hash 和 patch 内容。

对应说明：[runtime-hook 配置化动态验证](2026-12-22-runtime-hook配置化动态验证.md)。
