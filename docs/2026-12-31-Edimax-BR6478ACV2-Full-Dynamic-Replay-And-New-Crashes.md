# Edimax BR-6478AC V2 1.23：全量动态复验与两个新崩溃候选

日期：2026-12-31
目标：Edimax BR-6478AC V2，firmware **1.23**
二进制：`/bin/webs`，MIPS32 little-endian，SHA-256 `8dccd5230765576d34a3b79fcf2d5955e732892a78b3e016c4f4ca79c3a09958`
证据目录：[docs/evidence/2026-12-31-edimax-dynamic-replay](evidence/2026-12-31-edimax-dynamic-replay)

## 0. 结论摘要

1. **动态复验完成**：`stage=dynamic_done`，63 records，**8 个 positive**。
   - 历史 truth 的 **6/6** 函数全部命中（`formAccept`、`formL2TPSetup`、`formPPTPSetup`、`formStaDrvSetup`、`mp`、`stainfo`），truth recall **100%**。
   - 额外发现 **2 个 truth 之外的新崩溃候选**：`formiNICWpsEnable`、`formAPModeSwitch`。
2. **两个新候选均完成重复复现**：
   - 参数均为 `wlan-url`，端点 `/goform/formiNICWpsEnable`、`/goform/formAPModeSwitch`；
   - 64B/200B 正常响应，512B 触发 `SIGSEGV`，每个函数 **3/3 次重复均崩溃**；
   - 静态链都是 `websGetVar("wlan-url") -> memcpy(a1, ...)`，此前静态结论为 `review`，不在旧 truth 中。
3. **NVD 核对**：
   - 6 个 truth positive 中，`stainfo`、`mp` 直接对应 NVD 的 BR-6478AC V2 1.23 CVE；`formPPTPSetup` 对应 `CVE-2026-129250`（BR6478ACV2 1.23）；`formAccept`、`formL2TPSetup`、`formStaDrvSetup` 有 BR-6478AC 1.23 相关 CVE（非 V2 产品字符串）。
   - 新候选 `formiNICWpsEnable`、`formAPModeSwitch` 的 NVD keyword 查询均为 0 命中；暂按新崩溃候选处理，尚未确认 CVE。
   - NVD 还列出 BR-6478AC V2 的 `CVE-2026-12806`（formWlSiteSurvey）、`CVE-2026-12807`（setWAN）、`CVE-2026-12809`（wiz_5in1_redirect）；这些函数本轮动态结果为 **unverified**，没有复现成功，不能宣称覆盖全部 V2 CVE。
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
- 这些函数里包含 NVD 已知 V2 CVE 的 `formWlSiteSurvey`、`setWAN`、`wiz_5in1_redirect`，本轮**没有复现为 positive**。

累计 28 个非 positive 函数为 `dynamic_no_crash`，45 条 unverified 链分布在 27 个函数上。36 次服务重启中，大部分是 `previous result unverified (possible blocked service)` 触发的自动重启；没有重启失败的记录。

### 2.3 动态工具行为

本轮进一步验证并暴露了以下行为：

- `restart after unverified/possibly blocked` 机制确实在 Edimax 上频繁生效，避免服务阻塞污染后续候选；
- 错误页/无响应会被正确记为 `dynamic_unverified`，没有误记为 no-crash；
- 但仍有大量 unverified，说明**字段/请求恢复能力不足**是下一步主要工具改进方向；
- coverage feedback 对 55 个非 positive 候选执行，未产生额外 positive。

## 3. 新崩溃候选的确认

### 3.1 `formiNICWpsEnable` / `formAPModeSwitch`

两者都位于 `/bin/webs`，静态 report 中此前为 `review`：

- `formiNICWpsEnable` (`0x450b40`)：
  - source `websGetVar("wlan-url")`
  - sink `memcpy(a1, v14, ...)`
  - 旧 Static 决策：review（chain 2 keep，其他 chain demoted）
- `formAPModeSwitch` (`0x481fd4`)：
  - source `websGetVar("wlan-url")`
  - sink `memcpy(a1, v13, ...)`
  - 旧 Static 决策：review（chain 0 keep）

动态请求：

```text
POST /goform/formiNICWpsEnable
Authorization: Basic admin:1234
Content-Type: application/x-www-form-urlencoded

wlan-url=AAAA...(64 / 200 / 512 bytes)
```

`/goform/formAPModeSwitch` 同理。

手工对照脚本：[edimax_crash_probe.py](evidence/2026-12-31-edimax-dynamic-replay/edimax_crash_probe.py)
原始输出：[edimax-crash-probe.json](evidence/2026-12-31-edimax-dynamic-replay/edimax-crash-probe.json)

| 函数 | 64B | 200B | 512B（3 次） |
|---|---|---|---|
| `formiNICWpsEnable` | 302，健康 | 302，健康 | **3/3 SIGSEGV，服务死亡** |
| `formAPModeSwitch` | 302，健康 | 302，健康 | **3/3 SIGSEGV，服务死亡** |

崩溃日志（HTTP 服务仍可能先返回 302，随后进程死亡）：

```text
caught SIGSEGV, dumping core in /tmp
qemu: uncaught target signal 6 (Aborted) - core dumped
```

手工探测中对照组 `GET /` 正常，崩溃后 `/` 连接被拒绝。两个函数均为**认证后内存破坏崩溃候选**；由于 512B 以下 64/200B 不崩溃，需要进一步确认精确边界、栈/堆布局、是否可利用，以及是否与已有 CVE 重叠。NVD 对这两个函数名的 keyword 查询无结果。

## 4. CVE / truth 核对

- 历史 truth：6 个函数，本轮 6/6 命中。
- NVD keyword 查询（2026-12-31）：
  - `Edimax BR-6478AC`：27 条
  - `BR-6478AC V2`：5 条（`CVE-2026-12806`、`12807`、`12808`、`12809`、`12810`）
  - `formiNICWpsEnable`：0 条
  - `formAPModeSwitch`：0 条
- 正面 CVE 对应：
  - `stainfo` → `CVE-2026-12808`（BR-6478AC V2 1.23）
  - `mp` → `CVE-2026-12810`（BR-6478AC V2 1.23）
  - `formPPTPSetup` → `CVE-2026-129250`（BR6478ACV2 1.23）
  - `formAccept` → `CVE-2026-9440`（BR-6478AC 1.23；相关型号/版本）
  - `formL2TPSetup` → `CVE-2026-9443`（BR-6478AC 1.23；相关型号/版本）
  - `formStaDrvSetup` → `CVE-2026-10127`（BR-6478AC 1.23；相关型号/版本）
- 未复现的已知 V2 CVE：`CVE-2026-12806`（`formWlSiteSurvey`）、`CVE-2026-12807`（`setWAN`）、`CVE-2026-12809`（`wiz_5in1_redirect`）在本轮为 unverified；不能把本轮 6/6 truth 解释为全部 NVD CVE 已覆盖。
- `CVE-2024-40750` 涉及 MX6200 1.0.8 的安装期 Wi-Fi 密码明文传输，与本固件 1.23 及本轮本地动态测试无关。

CVE 核对文件：[cve-crosscheck.json](evidence/2026-12-31-edimax-dynamic-replay/cve-crosscheck.json)
truth 评分：[truth-score.json](evidence/2026-12-31-edimax-dynamic-replay/truth-score.json)

## 5. 证据与文件

- 动态结果：[result.json](evidence/2026-12-31-edimax-dynamic-replay/result.json)
- 汇总：[summary.json](evidence/2026-12-31-edimax-dynamic-replay/summary.json)
- 完整日志：[fulltest.log](evidence/2026-12-31-edimax-dynamic-replay/fulltest.log)
- 逐候选动态/覆盖 JSON 包：[artifacts.tar.gz](evidence/2026-12-31-edimax-dynamic-replay/artifacts.tar.gz)
- 历史 138 报告包：[edimax-prior-reports.tar.gz](evidence/2026-12-31-edimax-dynamic-replay/edimax-prior-reports.tar.gz)
- 8 个 positive 的静态 report 副本：[positive-reports/](evidence/2026-12-31-edimax-dynamic-replay/positive-reports)
- 新候选重复复现原始输出：[edimax-crash-probe.json](evidence/2026-12-31-edimax-dynamic-replay/edimax-crash-probe.json)
- fresh multi-scanner：[multi-scan.json](evidence/2026-12-31-edimax-dynamic-replay/multi-scan.json)
- accepted adapter / staged / 动态脚本：[edimax-accepted-adapter.json](evidence/2026-12-31-edimax-dynamic-replay/edimax-accepted-adapter.json)、[edimax-staged.json](evidence/2026-12-31-edimax-dynamic-replay/edimax-staged.json)、[edimax_final_fulltest.py](evidence/2026-12-31-edimax-dynamic-replay/edimax_final_fulltest.py)

## 6. 后续

1. 对 `formiNICWpsEnable` / `formAPModeSwitch` 做精确边界和内存布局分析（确认栈溢出/容量、可利用性），再判断是否属于新 CVE。
2. 改进动态字段恢复：从页面/JS/错误页完整字段集合恢复，解决 27 个 unverified 函数，尤其是 3 个已知 V2 CVE。
3. 如要求严格 fresh 全量，重跑 Edimax 141 候选 Study；当前动态使用的是历史 full-static 报告。
