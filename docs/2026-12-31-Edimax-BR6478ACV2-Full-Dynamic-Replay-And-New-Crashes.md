# Edimax BR-6478AC V2 1.23：全量动态复验、19 条 CVE 动态证据与共享重定向溢出

日期：2026-12-31
目标：Edimax BR-6478AC V2，firmware **1.23**
二进制：`/bin/webs`，MIPS32 little-endian，SHA-256 `8dccd5230765576d34a3b79fcf2d5955e732892a78b3e016c4f4ca79c3a09958`
证据目录：[docs/evidence/2026-12-31-edimax-dynamic-replay](evidence/2026-12-31-edimax-dynamic-replay)

## 0. 结论摘要

1. **动态复验完成**：`stage=dynamic_done`，63 records，**8 个 positive**。
   - 历史 truth 的 **6/6** 函数全部命中（`formAccept`、`formL2TPSetup`、`formPPTPSetup`、`formStaDrvSetup`、`mp`、`stainfo`），truth recall **100%**。
   - 额外发现 **2 个 truth 之外的新崩溃候选**：`formiNICWpsEnable`、`formAPModeSwitch`。
2. **两个 truth 外 positive 进一步归因为共享的 `websRedirect` URL 缓冲区溢出**：
   - 原始 replay 的 `formiNICWpsEnable`、`formAPModeSwitch` 都把 `wlan-url` 传给 `websRedirect(a1, url)`；静态链为 `websGetVar("wlan-url") -> websRedirect -> memcpy(a1, ...)`；
   - 进一步测试发现 `wiz_5in1_redirect` 的 `submiturl`、`formTriggerPort` 的 `submit-url` 也在相同长度触发同样崩溃，因此不是两个独立 handler bug，而是一个共享重定向入口溢出；
   - 精确阈值：201B 正常，202B+ 崩溃（202B SIGSEGV、203B SIGILL、204–256B SIGSEGV；512B 3/3）；详见第 3 节。
3. **NVD 核对与补充动态验证**：
   - 6 个 truth positive 中，`stainfo`、`mp` 直接对应 NVD 的 BR-6478AC V2 1.23 CVE；`formPPTPSetup` 对应 `CVE-2026-129250`（BR6478ACV2 1.23）；`formAccept`、`formL2TPSetup`、`formStaDrvSetup` 有 BR-6478AC 1.23 相关 CVE（非 V2 产品字符串）。
   - 新候选 `formiNICWpsEnable`、`formAPModeSwitch` 的 NVD keyword 查询均为 0 命中；暂按新崩溃候选处理，尚未确认 CVE。
   - NVD `BR-6478AC V2` 产品字符串相关共 **6 个 CVE**：`CVE-2026-12806`（formWlSiteSurvey）、`CVE-2026-12807`（setWAN）、`CVE-2026-12808`（stainfo）、`CVE-2026-12809`（wiz_5in1_redirect）、`CVE-2026-12810`（mp），以及 `CVE-2026-129250`（formPPTPSetup，NVD 描述为 BR6478ACV2 1.23）。**6/6 均有动态证据**：原 replay 的 12808/12810/129250，本轮补充的 12806/12807/12809（详见第 4 节）。
   - 另有 **13 条 NVD `Edimax BR-6478AC 1.23` 关联 CVE**在本轮 V2 目标上动态复现（同函数/同端点；V2 产品字符串未在 NVD 列出）：`CVE-2026-9440`、`9441`、`9442`、`9443`、`10125`、`10127`、`10163`、`10164`、`10165`、`10166`、`147356`、`147357`、`147358`（详见第 5 节）。
   - 合计 **19 条 CVE、18 个有动态证据的 positive 函数**（原 replay 8 个 + 补充定向探测 10 个）；原始 63-record replay 的 8 个 positive 与 truth 6/6 保持不变。
4. **口径**：动态复验使用已有的 138 份 full-static reports（历史 full-static 语料），不是重新完成 141 候选的新 Study；fresh multi-scanner 已单独跑了 141 候选。运行时使用历史 Edimax qemu-mipsel / `/etc.tmp` / mtdblock harness，属于 runtime-assisted。

## 1. 静态与运行输入

### 1.1 本轮 fresh 静态扫描

- `multi_scanner`（`sink,auth,credentials,lua` 中的 C 三类）：
  - source-sink candidates：**141**（历史为 140）
  - auth-logic：676 扫描 / 543 反编译 / 133 errors / **0 hit**
  - credentials：**57** 条 review 候选
- 结论：从当前代码 fresh 重跑 multi-scanner 正常，候选规模与历史一致（141 vs 140）。
- 说明：本轮也启动了 141 候选的 fresh full Study，但每个候选 decompile/Study 耗时约 1–2 分钟，完成 8 个后停止；这 8 个均 unresolved，**未用于动态复验**。动态复验使用 2026-12-20 已完成的 138 份 full-static reports：
  - 138 analyzed：unresolved 71 / review 34 / keep 32 / demoted 1
  - dynamic_queue 合计 63
  - 旧 truth 6 个函数来自旧动态基线。

> 因此，本次 Edimax 的准确口径是：**fresh multi-scanner + 历史 full-static reports 上的 full dynamic replay**，不是 fresh full-static Study + dynamic。后续若要求严格 fresh full-static，需要用当前代码重跑全部 141 个候选。

### 1.2 运行时

- 沿用历史 Edimax MIPS harness：`qemu-mipsel-static`、`/bin/webs` (Boa/0.94.14rc21)、`/etc.tmp` 运行树恢复、mtdblock donor 文件。
- 使用历史 solved adapter，并把 `authenticated_request` 设为 Basic `admin:1234`、acceptance 为 `http_last_status 200`。
- 手动验证 adapter accepted，`GET /` 返回 200。
- 动态复验阶段没有 LLM 调用；fresh discovery 未在本轮执行。

## 2. 动态结果

| 指标 | 值 |
|---|---:|
| records | 63 |
| positive functions | **8** |
| `dynamic_confirmed` | 2 |
| `dynamic_crash` | 7 |
| `dynamic_unverified` | 45 |
| `dynamic_no_crash` | 60 |
| service restarts | 36 |
| coverage planned / attempted | 55 / 55（8 个 positive 跳过） |
| coverage positive | 0（errors=[]） |
| elapsed | 约 1760 s（29.3 分钟） |

### 2.1 8 个 positive

| 函数 | 文件夹 | verdict | 备注 |
|---|---|---|---|
| `formiNICWpsEnable` | `450b40` | dynamic_crash | **新候选**，512B `wlan-url` |
| `formL2TPSetup` | `4617e8` | dynamic_crash | truth |
| `formPPTPSetup` | `464128` | dynamic_crash | truth；NVD 对应 `CVE-2026-129250` |
| `formAccept` | `47223c` | dynamic_confirmed | truth；命令注入 marker |
| `stainfo` | `477314` | dynamic_confirmed + dynamic_crash | truth；NVD 对应 `CVE-2026-12808` |
| `mp` | `4775ec` | dynamic_crash | truth；NVD 对应 `CVE-2026-12810` |
| `formAPModeSwitch` | `481fd4` | dynamic_crash | **新候选**，512B `wlan-url` |
| `formStaDrvSetup` | `4914e8` | dynamic_crash | truth；相关 `CVE-2026-10127` |

truth 命中：`6/6 = 100%`（truth 定义见 [truth-edimax.json](evidence/2026-12-31-edimax-dynamic-replay/truth-edimax.json)）。
动态记录中的 truth 函数全部出现，无 truth 漏跑。

### 2.2 未验证项

45 条链（27 个非 positive 函数）为 `dynamic_unverified`，主要原因是：

- 固件返回错误页（`ERR_MSG`/`invalid` 等），说明字段名或字段集合不全；
- 或服务未返回 HTTP 响应（超时/连接关闭），无法确认请求进入 handler；
- 这些函数里包含 NVD 已知 V2 CVE 的 `formWlSiteSurvey`、`setWAN`、`wiz_5in1_redirect`，在原始 63-record replay 中为 unverified；本轮随后通过补充定向探测全部复现（见第 4 节），原始 `result.json` 的 verdict totals 保持不变。

累计 28 个非 positive 函数为 `dynamic_no_crash`，45 条 unverified 链分布在 27 个函数上。36 次服务重启中，大部分是 `previous result unverified (possible blocked service)` 触发的自动重启；没有重启失败的记录。

### 2.3 动态工具行为

本轮进一步验证并暴露了以下行为：

- `restart after unverified/possibly blocked` 机制确实在 Edimax 上频繁生效，避免服务阻塞污染后续候选；
- 错误页/无响应会被正确记为 `dynamic_unverified`，没有误记为 no-crash；
- 但仍有大量 unverified，说明**字段/请求恢复能力不足**是下一步主要工具改进方向；
- coverage feedback 对 55 个非 positive 候选执行，未产生额外 positive。
- 本轮定位到字段恢复缺口：`guard_fields` 原只识别 AC15 `sub_2BA8C` getter，不识别 Edimax `websGetVar` 的布尔/数值 selector，也漏掉 breakpoint code 中的条件；已扩展并补单元测试（见 4.4 节）。

## 3. 共享的 `websRedirect` URL 缓冲区溢出

### 3.1 根因定位

原始 replay 中 `formiNICWpsEnable`、`formAPModeSwitch` 被记为两个 truth 外 positive。进一步检查伪代码和静态链后，发现两个 handler 都没有直接拷贝 `wlan-url`，而是把它传给 `websRedirect`：

- `formiNICWpsEnable` (`0x450b40`)：`v14 = websGetVar("wlan-url"); return websRedirect(a1, v14);`
- `formAPModeSwitch` (`0x481fd4`)：`v13 = websGetVar("wlan-url"); return websRedirect(a1, v13);`
- 静态链将 `websRedirect` 内的诱导 sink 标为 `memcpy(a1, url)`（wrapper `websRedirect`；`websRedirect` 位于 `0x414bb0`，其伪代码为 `a1[21] = 0; send_r_moved_perm(a1, a2); return 0;`；`send_r_moved_perm` 的函数体在旧 Study 中因预算/缺失未展开）。

本轮已通过 GOT 解析确认 `websRedirect` 的调用目标是 `send_r_moved_perm`（`0x41051c`），并对其做了反汇编核查：栈帧约 `0x19f8`，存在 `"http://%s/%s"` 的 URL 拼接和 `Location:`/HTML 响应格式化路径，保存寄存器位于 `sp+0x19e0`–`sp+0x19f0`；`s2=sp+0x1918` 到保存寄存器区域仅约 200B，与 201B/202B 阈值一致。详见 [send_r_moved_perm-disassembly-notes.md](evidence/2026-12-31-edimax-dynamic-replay/send_r_moved_perm-disassembly-notes.md)。

随后测试了另外两个 `websRedirect` 调用点：

- `wiz_5in1_redirect`：`v25 = websGetVar("submiturl"); return websRedirect(a1, v25)`；请求 `rep_enable5g=1&rep_enable2g=1&submiturl=...`
- `formTriggerPort`：`v113 = websGetVar("submit-url"); return websRedirect(a1, v113)`；请求 `submit-url=...`

### 3.2 可达入口与边界

手工脚本：[edimax_probe_redirect_boundary.py](evidence/2026-12-31-edimax-dynamic-replay/edimax_probe_redirect_boundary.py)、[edimax_probe_redirect_shared.py](evidence/2026-12-31-edimax-dynamic-replay/edimax_probe_redirect_shared.py)、[edimax_probe_redirect_threshold.py](evidence/2026-12-31-edimax-dynamic-replay/edimax_probe_redirect_threshold.py)、[edimax_probe_redirect_threshold2.py](evidence/2026-12-31-edimax-dynamic-replay/edimax_probe_redirect_threshold2.py)

原始输出：[newcandidate-boundary](evidence/2026-12-31-edimax-dynamic-replay/edimax-newcandidate-boundary.json)、[redirect-shared](evidence/2026-12-31-edimax-dynamic-replay/edimax-redirect-shared-probe.json)、[threshold](evidence/2026-12-31-edimax-dynamic-replay/edimax-redirect-threshold.json)、[threshold2](evidence/2026-12-31-edimax-dynamic-replay/edimax-redirect-threshold2.json)

| 入口 | 参数 | 结果 |
|---|---|---|
| `formiNICWpsEnable` | `wlan-url` | 200B 正常（302）；256/300/350/400/448/512/768B 均 SIGSEGV；512B **3/3** |
| `formAPModeSwitch` | `wlan-url` | 200B 正常（302）；256–768B 均 SIGSEGV；512B **3/3** |
| `wiz_5in1_redirect` | `submiturl`（`rep_enable5g=1&rep_enable2g=1`） | 200B 正常；256/512B SIGSEGV |
| `formTriggerPort` | `submit-url` | 201B 正常；202B SIGSEGV；203B SIGILL；204–256B SIGSEGV |

HTTP 响应仍可能先返回 302（或带 Location 的响应），随后进程死亡：

```text
caught SIGSEGV, dumping core in /tmp
qemu: uncaught target signal 6 (Aborted) - core dumped
```

另一次 203B 边界测试记录为：

```text
qemu: uncaught target signal 4 (Illegal instruction) - core dumped
```

所有测试均为认证后请求（Basic `admin:1234`）；未认证请求不能到达该路径。NVD 对 `formiNICWpsEnable`、`formAPModeSwitch`、`formTriggerPort` 的 keyword 查询均无对应条目；该共享重定向溢出目前按**未分配 CVE 的 post-auth 崩溃候选**处理。

### 3.3 结论与边界

- 这是至少 4 个 handler 可达的**共享 redirect URL 缓冲区溢出**，不是两个独立漏洞；原 replay 的 `formiNICWpsEnable`/`formAPModeSwitch` positive 仍保留，但其根因归并到 `websRedirect`/`send_r_moved_perm`。
- 201B 正常、202B 即触发崩溃，说明拷贝目标很小（需结合 `send_r_moved_perm` 反汇编确认是栈缓冲区还是请求结构内的固定字段）；本轮尚未证明控制流劫持或 RCE。
- 其他调用 `websRedirect` 的 handler（如 `formWpsStart`、`setWAN`、site-survey）可能同样可达；未逐一穷尽。

## 4. 三个已知 V2 CVE 的补充动态验证

原始 replay 中 `formWlSiteSurvey`、`setWAN`、`wiz_5in1_redirect` 为 `dynamic_unverified`。从旧 full-static report 的伪代码和 `flow` guard 恢复出进入漏洞分支所需的 selector 字段后，使用同一 Edimax 最小运行时、同一 adapter（Basic `admin:1234`）做了定向探测：

- 探测脚本：[edimax_known_cve_probe.py](evidence/2026-12-31-edimax-dynamic-replay/edimax_known_cve_probe.py)、[edimax_known_cve_probe2.py](evidence/2026-12-31-edimax-dynamic-replay/edimax_known_cve_probe2.py)
- 原始输出：[probe1](evidence/2026-12-31-edimax-dynamic-replay/edimax-known-cve-probe.json)、[probe2](evidence/2026-12-31-edimax-dynamic-replay/edimax-known-cve-probe2.json)、[probe3](evidence/2026-12-31-edimax-dynamic-replay/edimax-known-cve-probe3.json)
- 汇总：[known-cve-dynamic-summary.json](evidence/2026-12-31-edimax-dynamic-replay/known-cve-dynamic-summary.json)

### 4.1 CVE-2026-12806：`formWlSiteSurvey` 缓冲区溢出

NVD：`/goform/formWlSiteSurvey`，参数 `selSSID`，buffer overflow。

静态伪代码显示 `selSSID` 处理位于 `if ( *(_BYTE *)websGetVar(a1, "done", "") )` 分支内；原始 replay 只发送了 `selSSID`，没有 `done`。补充请求：

```text
POST /goform/formWlSiteSurvey
Authorization: Basic admin:1234
done=1&selSSID=AAAA...(n bytes)&selChan=1
```

| 输入 | 结果 |
|---|---|
| 64 / 256 / 512 / 1024 B `selSSID` | HTTP 933，`GET /` 健康（1402 B） |
| 1025 B | 无 HTTP 响应，`GET /` 仍健康，未观察到 SIGSEGV |
| 1100 / 1200 / 1400 / 1600 / 1800 / 2048 B | 无 HTTP 响应，`GET /` 连接被拒绝；进程日志出现 SIGSEGV |
| 2048 B 重复 3 次 | **3/3 SIGSEGV，服务死亡** |

崩溃日志：

```text
caught SIGSEGV, dumping core in /tmp
qemu: uncaught target signal 6 (Aborted) - core dumped
```

结论：**`dynamic_crash`**；认证后的长 `selSSID` 请求触发 SIGSEGV，符合 CVE-2026-12806 的缓冲区溢出描述。精确栈布局和可利用性尚未继续分析。

### 4.2 CVE-2026-12807：`setWAN` 命令注入

NVD：`/goform/setWAN`，参数 `pppUserName` / `pptpUserName` / `L2TPUserName`，command injection。

静态伪代码显示三个分支分别由 `wanMode` 选择：

- `wanMode=2` → `pppUserName`
- `wanMode=3` → `pptpUserName`
- `wanMode=6` → `L2TPUserName`

每个分支都会拼出 `echo %s > /tmp/UserName` 并调用 `system()`。伪代码中的循环会在 `;`（59）处截断输入；因此：

- `x; touch /tmp/...; #` 的分号 payload 被截断，**没有 marker**；但 `/tmp/UserName` 被写入（2 B），证明该分支确实执行；
- 使用命令替换 `x$(touch /tmp/...)` 或反引号可绕过该分号过滤。

结果：

| 请求 | marker |
|---|---|
| `wanMode=2&pppUserName=x$(touch /tmp/edimax_setwan_ppp2)` | **创建** |
| `wanMode=3&pptpUserName=x$(touch /tmp/edimax_setwan_pptp2)` | **创建** |
| `wanMode=6&L2TPUserName=x$(touch /tmp/edimax_setwan_l2tp2)` | **创建** |
| `wanMode=2&pppUserName=x\`touch /tmp/edimax_setwan_ppp3\`` | **创建** |
| `wanMode=2&pppUserName=normaluser`（对照） | 未创建 |
| `wanMode=2&pppUserName` 的 `$()` payload 重复 3 次 | **3/3 创建** |

setWAN 的 HTTP 响应为 0 字节（连接关闭），但请求后 `GET /` 仍返回 1402 B，服务存活；marker 创建是命令执行的直接证据。结论：**`dynamic_confirmed`** 命令注入。

### 4.3 CVE-2026-12809：`wiz_5in1_redirect` 命令注入

NVD：`/goform/wiz_5in1_redirect`，参数 `newpass`，command injection。

静态伪代码显示 `newpass` 位于 `if ( *(_BYTE *)websGetVar(a1, "updateLogInPw_page", "") )` 分支内，随后：

```c
sprintf(v65, "echo %s > /tmp/newLoginPW", Var);
system(v3);
```

结果：

| 请求 | marker |
|---|---|
| `updateLogInPw_page=1&newpass=x; touch /tmp/edimax_wiz_marker; #` | **创建** |
| `updateLogInPw_page=1&newpass=x$(touch /tmp/edimax_wiz_marker2)` | **创建** |
| `updateLogInPw_page=1&newpass=x$(touch /tmp/edimax_wiz_marker3)` 重复 3 次 | **3/3 创建** |
| 不带 `updateLogInPw_page`（对照） | 未创建 |
| `updateLogInPw_page=1&newpass=normalpass`（对照） | 未创建 |

带 selector 的注入请求返回 HTTP 184，服务保持健康。结论：**`dynamic_confirmed`** 命令注入。

### 4.4 NVD V2 CVE 覆盖汇总

| CVE | 函数 | 参数 | 恢复的 selector | 动态结论 | 证据 |
|---|---|---|---|---|---|
| `CVE-2026-12806` | `formWlSiteSurvey` | `selSSID` | `done` | `dynamic_crash` | probe1/2 |
| `CVE-2026-12807` | `setWAN` | `pppUserName` / `pptpUserName` / `L2TPUserName` | `wanMode` | `dynamic_confirmed` | probe1/2/3 |
| `CVE-2026-12808` | `stainfo` | `interface` | — | `dynamic_confirmed` | 原始 replay / `result.json` |
| `CVE-2026-12809` | `wiz_5in1_redirect` | `newpass` | `updateLogInPw_page` | `dynamic_confirmed` | probe1/2 |
| `CVE-2026-12810` | `mp` | `command` | — | `dynamic_crash` | 原始 replay / `result.json` |
| `CVE-2026-129250` | `formPPTPSetup` | `pptpUserName` | — | `dynamic_crash` | 原始 replay / `result.json` |

即 NVD `BR-6478AC V2` 产品字符串相关的 **6/6** 个 CVE 现均有动态证据；原始 63-record replay 的 8 个 positive 与 truth 6/6 结论不变，上述 12806/12807/12809 为补充定向验证。

### 4.5 字段恢复工具修复

原始 replay 的 3 个已知 CVE 落在 unverified，直接原因是 `mango/dynamic/guard_fields.py` 的字段提示只识别 AC15 的 `sub_2BA8C` getter，未识别 Edimax 的：

- `if ( *(_BYTE *)websGetVar(a1, "done", "") )` 这类 truthy selector；
- `Var = websGetVar(a1, "wanMode", ""); v78 = atoi(Var); if ( v78 == 2/3/6 )` 这类数值 selector；
- `flow.breakpoints[*].location.code` 中记录、未出现在 chain `guard` 中的 `updateLogInPw_page` 条件；
- 只有 `source_param`、没有 `source.arguments` 的 getter 字段。

本轮扩展了 `guard_fields.py`，并增加 [tests/test_guard_fields.py](../tests/test_guard_fields.py) 用例；在真实旧 report 上重新生成候选字段，已得到 `done`、`wanMode`（含 2/3/6）和 `updateLogInPw_page`，见 [guard-field-candidates-after-fix.json](evidence/2026-12-31-edimax-dynamic-replay/guard-field-candidates-after-fix.json)。

进一步发现 `addFolder`、`doConnectTest` 等 selector 根本不在 `report.json` 的 chain guard/breakpoint 片段中（只存在于完整伪代码里）；因此又增加了：

- `if ( *alias )` / `if ( !*alias || ... )` 的 alias-truthy 识别；
- `_BYTE *`/`const char *` 形式 websGetVar 赋值别名；
- `pseudocode_from_state()`：从 `state.json` 的完整 handler 伪代码提取 hints；
- `report_field_hints(..., pseudocode=...)` / `field_candidates(..., pseudocode=...)` 参数，`dynamic_guard_probe` 在存在 `state.json` 时自动加载并传入。

在真实旧 report + state 上重新生成候选字段，已恢复 `addFolder`/`editFolder`、`doConnectTest` 等，见 [guard-field-candidates-from-pseudocode.json](evidence/2026-12-31-edimax-dynamic-replay/guard-field-candidates-from-pseudocode.json)。`test_guard_fields` 13 tests OK，`test_dynamic_guard_probe` + `test_guard_fields` 15 tests OK，全量测试 **935 tests OK（skipped=10）**；日志见 [test-guard-probe-round9.log](evidence/2026-12-31-edimax-dynamic-replay/test-guard-probe-round9.log)、[full-test-suite-round9.log](evidence/2026-12-31-edimax-dynamic-replay/full-test-suite-round9.log)。

**端到端 guard probe 回归**：用 `formUSBAccount` 的 `report.json` + `state.json` + `dynamic.json` 构造测试目录并调用 `run_for_folder`。guard probe 自动从 `state.json` 恢复 `addFolder`/`editFolder`，对 chain 4（`UserName -> strcpy`）从原始 `dynamic_unverified` 得到 **`dynamic_crash`**：64B no-crash，200B SIGSEGV；发送字段包含 `addFolder`、`editFolder`、`UserName` 等。结果见 [formUSBAccount-guard-probe.json](evidence/2026-12-31-edimax-dynamic-replay/formUSBAccount-guard-probe.json)、[formUSBAccount-guard-probe.out](evidence/2026-12-31-edimax-dynamic-replay/formUSBAccount-guard-probe.out)。完整主 replay 尚未重跑。

静态 CVE report 副本：
- [formWlSiteSurvey-48b538-report.json](evidence/2026-12-31-edimax-dynamic-replay/known-cve-reports/formWlSiteSurvey-48b538-report.json)
- [setWAN-46a9dc-report.json](evidence/2026-12-31-edimax-dynamic-replay/known-cve-reports/setWAN-46a9dc-report.json)
- [wiz_5in1_redirect-46c200-report.json](evidence/2026-12-31-edimax-dynamic-replay/known-cve-reports/wiz_5in1_redirect-46c200-report.json)

## 5. BR-6478AC 1.23 关联 CVE 的补充动态验证

NVD 中还有一批产品字符串为 `Edimax BR-6478AC 1.23`（而非 V2）的条目；它们的函数、端点和 `/bin/webs` 实现与 V2 镜像相同。本轮对这些函数也做了定向动态验证，结果按**跨型号关联 CVE**记录，不把它们算作新的 V2 产品字符串 CVE。汇总见 [related-cve-dynamic-summary.json](evidence/2026-12-31-edimax-dynamic-replay/related-cve-dynamic-summary.json)。

### 5.1 从静态伪代码恢复的附加条件

- `formiNICSiteSurvey`：与 `formWlSiteSurvey` 同模式，`done=1` 才进入 `selSSID` 分支。
- `formUSBAccount` / `formUSBFolder`：`addFolder` 非空才进入 `strcpy` 分支；目标为小缓冲区（`int v15[16]` / `_WORD v19[48]`）。
- `formWlbasic` / `formiNICbasic`：`rootAPmac` 进入 `sprintf("echo '%s' > ...") -> system()`；需要 `doConnectTest=1`；伪代码会截断分号，因此用单引号逃逸 + `$(...)`。
- `formPPPoESetup`：`pppMTU` 为空时走 `pppUserName -> strcat(&v246, ...)` 分支。
- `formWanTcpipSetup`：`ipMode=ppp` 才进入 `pppUserName -> strcat` 分支。
- `setWAN`：`pptpIpMode=1` / `L2TPIpMode=1` 时，`pptpIPAddr` / `L2TPIPAddr` 等地址参数被 `strcpy` 到 `v73[128]`。
- `formWlbasic` / `formiNICbasic` 的 `pskValue`：`method=2`（WPA-PSK）时读取 `pskValue` 并进入后续拷贝路径；原静态链因参数名通过变量传递而未进入 dynamic queue。

### 5.2 新增确认结果

| CVE | 函数 | 参数 | selector / 条件 | 动态结果 | 证据 |
|---|---|---|---|---|---|
| `CVE-2026-9440` | `formAccept` | `submit-url` | — | `dynamic_confirmed` | 原始 replay / [result.json](evidence/2026-12-31-edimax-dynamic-replay/result.json) |
| `CVE-2026-9443` | `formL2TPSetup` | `L2TPUserName` | — | `dynamic_crash` | 原始 replay / `result.json` |
| `CVE-2026-10127` | `formStaDrvSetup` | `rootAPmac` | — | `dynamic_crash` | 原始 replay / `result.json` |
| `CVE-2026-9442` | `formiNICSiteSurvey` | `selSSID` | `done=1` | `dynamic_crash`：1024B 正常，1025B 无响应但健康，1050B+ SIGSEGV；2048B 3/3 | [formiNICSiteSurvey probe](evidence/2026-12-31-edimax-dynamic-replay/edimax-formiNICSiteSurvey-probe.json) |
| `CVE-2026-10163` | `formUSBAccount` | `UserName` / `Password` | `addFolder=1` | `dynamic_crash`：UserName 128→144B、Password 112→120B 之间崩溃；256B 各 3/3；缺 `addFolder` 对照不崩溃 | [usb probe2](evidence/2026-12-31-edimax-dynamic-replay/edimax-usb-probe2.json)、[probe3](evidence/2026-12-31-edimax-dynamic-replay/edimax-usb-probe3.json) |
| `CVE-2026-10164` | `formUSBFolder` | `ShareName` / `SelectName` | `addFolder=1` | `dynamic_crash`：ShareName 352→383B、SelectName 320→384B 之间崩溃；512B 各 3/3；缺 `addFolder` 对照不崩溃 | [usb probe2](evidence/2026-12-31-edimax-dynamic-replay/edimax-usb-probe2.json)、[probe3](evidence/2026-12-31-edimax-dynamic-replay/edimax-usb-probe3.json) |
| `CVE-2026-10166` | `formWlbasic` | `rootAPmac` | `doConnectTest=1` | `dynamic_confirmed` 命令注入：`x'$(touch ...)'` marker 3/3；正常 MAC、无 `doConnectTest` 对照无 marker | [rootAPmac probe](evidence/2026-12-31-edimax-dynamic-replay/edimax-basic-rootmac-probe2.json) |
| `CVE-2026-9441` | `formiNICbasic` | `rootAPmac` | `doConnectTest=1` | `dynamic_confirmed` 命令注入：marker 3/3；正常 MAC、无 `doConnectTest` 对照无 marker | [rootAPmac probe](evidence/2026-12-31-edimax-dynamic-replay/edimax-basic-rootmac-probe2.json) |
| `CVE-2026-10125` | `formPPPoESetup` | `pppUserName` | `pppMTU` 为空 | `dynamic_crash`：256/512/1024/2048B SIGSEGV；512B 3/3；正常输入健康 | [ppp/setWAN probe](evidence/2026-12-31-edimax-dynamic-replay/edimax-ppp-setwan-probe.json)、[repeats](evidence/2026-12-31-edimax-dynamic-replay/edimax-extra-cve-repeats.json) |
| `CVE-2026-10165` | `formWanTcpipSetup` | `pppUserName` | `ipMode=ppp` | `dynamic_crash`：256/512B 正常，1024/2048B SIGSEGV；1024B 3/3；正常输入健康 | [ppp/setWAN probe](evidence/2026-12-31-edimax-dynamic-replay/edimax-ppp-setwan-probe.json)、[repeats](evidence/2026-12-31-edimax-dynamic-replay/edimax-extra-cve-repeats.json) |
| `CVE-2026-147356` | `setWAN` | `pptpIPAddr` / `L2TPIPAddr` 等 | `wanMode=3&pptpIpMode=1` 或 `wanMode=6&L2TPIpMode=1` | `dynamic_crash`：256B 正常，512B+ SIGSEGV；`pptpIPAddr` 512B 3/3；正常 IPv4 对照健康 | [ppp/setWAN probe](evidence/2026-12-31-edimax-dynamic-replay/edimax-ppp-setwan-probe.json)、[repeats](evidence/2026-12-31-edimax-dynamic-replay/edimax-extra-cve-repeats.json) |
| `CVE-2026-147357` | `formWlbasic` | `pskValue` | `method=2` | `dynamic_crash`：256/512B 正常，1024/2048B SIGSEGV；1024B 3/3；正常 pskValue 对照健康 | [pskValue probe](evidence/2026-12-31-edimax-dynamic-replay/edimax-pskvalue-probe.json)、[repeats](evidence/2026-12-31-edimax-dynamic-replay/edimax-pskvalue-repeats.json) |
| `CVE-2026-147358` | `formiNICbasic` | `pskValue` | `method=2` | `dynamic_crash`：256/512B 正常，1024/2048B SIGSEGV；1024B 3/3；正常 pskValue 对照健康 | [pskValue probe](evidence/2026-12-31-edimax-dynamic-replay/edimax-pskvalue-probe.json)、[repeats](evidence/2026-12-31-edimax-dynamic-replay/edimax-pskvalue-repeats.json) |

探测驱动脚本位于证据目录：`edimax_probe_*.py`；原始 JSON 输出覆盖了各长度、对照和重复用例。上述阈值中的“→”表示在已测的两个长度之间首次观察到稳定崩溃；例如 UserName 128B 不崩溃、144B 崩溃，未声称已定位精确到 1 字节的边界。

### 5.3 尚未动态验证的 NVD 关联项

- `CVE-2026-10126`：`formQoS`，参数 `selSSID`（NVD 映射与 V2 1.23 不一致）：`formQoS`（`0x4a0108`）完整伪代码有 45 个 `websGetVar` 调用，数值参数解析为 `sourPort`/`destPort`/`sourEdIp`/`destStIp`/`destEdIp`，全部字符串参数中均无 `selSSID`；整个 `/bin/webs` 只有 1 个 `selSSID` 字符串（`0x4bc5bc`），用于 site-survey。详见 [formQoS-selSSID-mapping-analysis.md](evidence/2026-12-31-edimax-dynamic-replay/formQoS-selSSID-mapping-analysis.md)。
- 另：`CVE-2025-14092`（`sub_416898`）、`CVE-2025-14093`（`sub_416990`）、`CVE-2025-14094`（`sub_44CCE4`）的 NVD 描述对应 **Edimax BR-6478AC V3 1.0.15**（`/boafrm/...` 端点），不属于 V2 1.23 目标，未纳入本轮 V2 验证范围。

### 5.4 工具状态

本轮新增的路由/selector（`addFolder`、`doConnectTest`、`ipMode=ppp`、`pppMTU`、`method=2` 等）部分来自对伪代码的人工复核；其中 `addFolder`/`editFolder`/`doConnectTest` 现已由 `guard_fields` 从 `state.json` 完整伪代码自动恢复，guard probe 也已接入该路径（见 4.5 节），并在 `formUSBAccount` 上取得端到端 `dynamic_crash` positive。个别字面量（例如 `method=2`）仍需从网页/伪代码人工确认；完整主 replay 尚未重跑。

## 6. CVE / truth 核对

- 历史 truth：6 个函数，本轮 6/6 命中。
- NVD keyword 查询（2026-12-31）：
  - `Edimax BR-6478AC`：27 条
  - `BR-6478AC V2`：5 条（`CVE-2026-12806`、`12807`、`12808`、`12809`、`12810`）；另按产品字符串 `BR6478ACV2` 补入 `CVE-2026-129250`（`formPPTPSetup`，见 [nvd-CVE-2026-129250.json](evidence/2026-12-31-edimax-dynamic-replay/nvd-CVE-2026-129250.json)）
  - `formiNICWpsEnable`：0 条
  - `formAPModeSwitch`：0 条
- 正面 CVE 对应：
  - `stainfo` → `CVE-2026-12808`（BR-6478AC V2 1.23）
  - `mp` → `CVE-2026-12810`（BR-6478AC V2 1.23）
  - `formPPTPSetup` → `CVE-2026-129250`（BR6478ACV2 1.23）
  - `formAccept` → `CVE-2026-9440`（BR-6478AC 1.23；相关型号/版本）
  - `formL2TPSetup` → `CVE-2026-9443`（BR-6478AC 1.23；相关型号/版本）
  - `formStaDrvSetup` → `CVE-2026-10127`（BR-6478AC 1.23；相关型号/版本）
- 已知 V2 CVE 的补充动态验证：原始 replay 中 `CVE-2026-12806`（`formWlSiteSurvey`）、`CVE-2026-12807`（`setWAN`）、`CVE-2026-12809`（`wiz_5in1_redirect`）为 unverified；补齐 selector 字段后已分别复现为 `dynamic_crash`（12806）和 `dynamic_confirmed` 命令注入（12807、12809），见第 4 节。加上原 replay 的 12808/12810/129250，V2 产品字符串相关的 6 个 CVE 现均有动态证据。
- 关联 CVE：NVD `Edimax BR-6478AC 1.23` 的 13 条跨型号条目在本轮 V2 目标上动态复现（第 5 节）；连同 V2 的 6 条，共 **19 条 CVE、18 个 positive 函数**有动态证据。`CVE-2026-10126`（`formQoS`/`selSSID`）保持未验证，且核对显示 NVD 映射与 V2 `formQoS` 不一致（见 5.3 节）；3 个 2025 `sub_*` 条目属于 BR-6478AC V3 1.0.15，超出本 V2 目标范围。
- `CVE-2024-40750` 涉及 MX6200 1.0.8 的安装期 Wi-Fi 密码明文传输，与本固件 1.23 及本轮本地动态测试无关。

CVE 核对文件：[cve-crosscheck.json](evidence/2026-12-31-edimax-dynamic-replay/cve-crosscheck.json)
truth 评分：[truth-score.json](evidence/2026-12-31-edimax-dynamic-replay/truth-score.json)

## 7. 证据与文件

- 动态结果：[result.json](evidence/2026-12-31-edimax-dynamic-replay/result.json)
- 汇总：[summary.json](evidence/2026-12-31-edimax-dynamic-replay/summary.json)
- 完整日志：[fulltest.log](evidence/2026-12-31-edimax-dynamic-replay/fulltest.log)
- 逐候选动态/覆盖 JSON 包：[artifacts.tar.gz](evidence/2026-12-31-edimax-dynamic-replay/artifacts.tar.gz)
- 历史 138 报告包：[edimax-prior-reports.tar.gz](evidence/2026-12-31-edimax-dynamic-replay/edimax-prior-reports.tar.gz)
- 8 个 positive 的静态 report 副本：[positive-reports/](evidence/2026-12-31-edimax-dynamic-replay/positive-reports)
- 已知/关联 CVE 的静态 report 副本：[known-cve-reports/](evidence/2026-12-31-edimax-dynamic-replay/known-cve-reports)
- 新候选重复复现原始输出：[edimax-crash-probe.json](evidence/2026-12-31-edimax-dynamic-replay/edimax-crash-probe.json)
- 共享 redirect 溢出边界/共享入口证据：[newcandidate-boundary](evidence/2026-12-31-edimax-dynamic-replay/edimax-newcandidate-boundary.json)、[shared](evidence/2026-12-31-edimax-dynamic-replay/edimax-redirect-shared-probe.json)、[threshold](evidence/2026-12-31-edimax-dynamic-replay/edimax-redirect-threshold.json)、[threshold2](evidence/2026-12-31-edimax-dynamic-replay/edimax-redirect-threshold2.json)
- `send_r_moved_perm` GOT/反汇编记录：[send_r_moved_perm-disassembly-notes.md](evidence/2026-12-31-edimax-dynamic-replay/send_r_moved_perm-disassembly-notes.md)
- 已知 CVE 定向探测：脚本 [edimax_known_cve_probe.py](evidence/2026-12-31-edimax-dynamic-replay/edimax_known_cve_probe.py)、[edimax_known_cve_probe2.py](evidence/2026-12-31-edimax-dynamic-replay/edimax_known_cve_probe2.py)；输出 [probe1](evidence/2026-12-31-edimax-dynamic-replay/edimax-known-cve-probe.json)、[probe2](evidence/2026-12-31-edimax-dynamic-replay/edimax-known-cve-probe2.json)、[probe3](evidence/2026-12-31-edimax-dynamic-replay/edimax-known-cve-probe3.json)
- 已知 CVE 汇总：[known-cve-dynamic-summary.json](evidence/2026-12-31-edimax-dynamic-replay/known-cve-dynamic-summary.json)
- 关联 CVE 汇总：[related-cve-dynamic-summary.json](evidence/2026-12-31-edimax-dynamic-replay/related-cve-dynamic-summary.json)
- 新增关联 CVE 探测驱动与输出：
  - [edimax_probe_formiNICSiteSurvey.py](evidence/2026-12-31-edimax-dynamic-replay/edimax_probe_formiNICSiteSurvey.py)、[edimax-formiNICSiteSurvey-probe.json](evidence/2026-12-31-edimax-dynamic-replay/edimax-formiNICSiteSurvey-probe.json)
  - [edimax_probe_usb.py](evidence/2026-12-31-edimax-dynamic-replay/edimax_probe_usb.py)、[usb probe](evidence/2026-12-31-edimax-dynamic-replay/edimax-usb-probe.json)、[usb probe2](evidence/2026-12-31-edimax-dynamic-replay/edimax-usb-probe2.json)、[usb probe3](evidence/2026-12-31-edimax-dynamic-replay/edimax-usb-probe3.json)
  - [edimax_probe_rootmac2.py](evidence/2026-12-31-edimax-dynamic-replay/edimax_probe_rootmac2.py)、[rootAPmac probe](evidence/2026-12-31-edimax-dynamic-replay/edimax-basic-rootmac-probe2.json)
  - [edimax_probe_ppp_setwan.py](evidence/2026-12-31-edimax-dynamic-replay/edimax_probe_ppp_setwan.py)、[ppp/setWAN probe](evidence/2026-12-31-edimax-dynamic-replay/edimax-ppp-setwan-probe.json)、[extra repeats](evidence/2026-12-31-edimax-dynamic-replay/edimax-extra-cve-repeats.json)
  - [edimax_probe_pskvalue.py](evidence/2026-12-31-edimax-dynamic-replay/edimax_probe_pskvalue.py)、[pskValue probe](evidence/2026-12-31-edimax-dynamic-replay/edimax-pskvalue-probe.json)、[pskValue repeats](evidence/2026-12-31-edimax-dynamic-replay/edimax-pskvalue-repeats.json)
- 修复后字段候选生成结果：[guard-field-candidates-after-fix.json](evidence/2026-12-31-edimax-dynamic-replay/guard-field-candidates-after-fix.json)
- 完整伪代码 selector 恢复结果：[guard-field-candidates-from-pseudocode.json](evidence/2026-12-31-edimax-dynamic-replay/guard-field-candidates-from-pseudocode.json)
- 端到端 guard probe 结果：[formUSBAccount-guard-probe.json](evidence/2026-12-31-edimax-dynamic-replay/formUSBAccount-guard-probe.json)、[输出](evidence/2026-12-31-edimax-dynamic-replay/formUSBAccount-guard-probe.out)
- `formQoS`/`selSSID` 映射核对：[formQoS-selSSID-mapping-analysis.md](evidence/2026-12-31-edimax-dynamic-replay/formQoS-selSSID-mapping-analysis.md)
- fresh multi-scanner：[multi-scan.json](evidence/2026-12-31-edimax-dynamic-replay/multi-scan.json)
- accepted adapter / staged / 动态脚本：[edimax-accepted-adapter.json](evidence/2026-12-31-edimax-dynamic-replay/edimax-accepted-adapter.json)、[edimax-staged.json](evidence/2026-12-31-edimax-dynamic-replay/edimax-staged.json)、[edimax_final_fulltest.py](evidence/2026-12-31-edimax-dynamic-replay/edimax_final_fulltest.py)

## 8. 后续

1. 对共享 `websRedirect`/`send_r_moved_perm` 溢出做 `send_r_moved_perm` 反汇编与栈/堆布局分析，扩展其他 `websRedirect` 调用点，判断可利用性及是否构成新的未分配 CVE。
2. `CVE-2026-10126` 的 `formQoS`/`selSSID` 映射与 V2 1.23 不一致（需另取对应固件版本核对）；2025 `sub_416898` / `sub_416990` / `sub_44CCE4` 属于 BR-6478AC V3 1.0.15，如需覆盖需另取 V3 固件。
3. `guard_fields` 已能恢复 `done`、`wanMode`、`updateLogInPw_page` 以及 `addFolder`、`doConnectTest` 等 selector（含完整伪代码路径）；后续需要实际运行 guard probe/主 replay 回归，把补充结果并入主 replay（当前补充结果独立于原始 63-record result）。
4. 如要求严格 fresh 全量，重跑 Edimax 141 候选 Study；当前动态使用的是历史 full-static 报告。
