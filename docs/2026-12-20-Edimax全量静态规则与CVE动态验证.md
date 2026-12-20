# Edimax BR-6478AC V2 v1.23：全量静态规则 → CVE 核对 → 动态验证

日期：2026-12-20。对象：`bin/webs`，SHA-256
`8dccd5230765576d34a3b79fcf2d5955e732892a78b3e016c4f4ca79c3a09958`。
本轮只跑本仓库的**规则线**（`agent.py study` 不带 `--model`），没有调用外部
Mango。所谓“全量”是指前一轮 Edimax 候选发现得到的两个危险符号候选池
**overflow 119 ∪ cmdi 94，按地址去重 140 个函数**，不是整个二进制的所有函数。

## 静态规则全量

命令参数与 AC15 truth35 基线一致：`--depth 2 --max-tools 24 --max-questions 8`，
模型关闭；每个候选一个独立 Study 目录。

| 结果 | 数量 |
|---|---:|
| 候选池（去重） | 140 |
| Study 完成 | 138 |
| 因 IDA 反编译失败未完成 | 2 |
| keep | **32** |
| review | 34 |
| unresolved | 71 |
| demoted | 1 |
| keep 链合计 | 249 |
| dynamic_queue 链合计 | **63**（32 个 keep 函数都有队列） |

两个未完成候选是 `getInfo @0x41ca90` 和 `formWizSetup @0x481264`；两次
重试都报 IDA 反编译失败（`Decompilation failed at ...`）。它们计为**未分析**，
没有算成 unresolved。重试时还因一个 IDA 反编译警告弹窗阻断过服务；关闭弹窗后
恢复，已把断言加入重跑脚本防止连续失败。

全量结果逐项（函数/地址/decision/链数/keep数/queue/CVE 名称匹配）在
[edimax_full_summary.json](evidence/2026-12-20-edimax-full-static/edimax_full_summary.json)；
动态汇总在
[edimax_full_dynamic_summary.jsonl](evidence/2026-12-20-edimax-full-static/edimax_full_dynamic_summary.jsonl)。

## CVE 核对

用仓库离线 NVD 索引（`data/nvd.sqlite3`），型号 `Edimax BR-6478AC V2`、
版本 `1.23`，对 140 个候选的函数名/提取到的路由做名称和上下文核对。结果
（仅提示，不等于权威适用性结论）：

- `model_version_match`：**4**
- `name_only`：39
- `no_name_match`：89
- `no_searchable_name`：8

4 个 model/version 命中都在 keep 中：

| 函数 | 地址 | CVE | 其后动态 |
|---|---|---|---|
| `stainfo` | 0x477314 | **CVE-2026-12808** | **dynamic_confirmed=1，另有 dynamic_crash=1** |
| `setWAN` | 0x46a9dc | CVE-2026-12807 | dynamic_no_crash=2 |
| `wiz_5in1_redirect` | 0x46c200 | CVE-2026-12809 | dynamic_no_crash=2 |
| `formWlSiteSurvey` | 0x48b538 | CVE-2026-12806 | dynamic_no_crash=2 |

本地 NVD 对 CVE-2026-12808 的描述明确包含：Edimax BR-6478AC V2 1.23、
`stainfo`、`/goform/stainfo`、参数 `interface`、**command injection**。
这和我们该函数的动态确认一致。

另外，`formStaDrvSetup`（CVE-2026-10127）在自动核对里是
`name_only`（其 `matches` 列表含 CVE-2026-10127）；它 static keep、有 2 条
dynamic_queue，但这次自动动态只命中 `dynamic_crash`，没有自动得到命令执行；
上一轮用公开 case 的 guard 手工种子时曾得到 exec-confirmed。两者应分开看。

## 动态验证

对 32 个静态 keep 的 **63 条 dynamic_queue** 全部跑 Mango `dynamic_runner`
（chroot+qemu-mipsel，Basic auth `admin:1234`，`max_payloads=6`，timeout=4，
`cmd=cp /etc/passwd /tmp/edimax_full_proof`，`check=/tmp/edimax_full_proof`）。
32 次运行的对照组全部 no-crash；`env_broken=false`。

| verdict | 链数 |
|---|---:|
| dynamic_confirmed | **2** |
| dynamic_crash | 5 |
| dynamic_unverified | 8 |
| dynamic_no_crash | 48 |

- **dynamic_confirmed 的两个函数**
  - `stainfo @0x477314`：chain 2 `interface -> system[ci]`，payload
    `;cp /etc/passwd /tmp/edimax_full_proof;` 得到 exec-confirmed，读回
    `/etc/passwd` 内容。这一函数同时命中 CVE-2026-12808 的 model/version
    CVE 名称核对。同一函数的另一条链 `interface -> sprintf[bof]` 在 200B 崩溃。
  - `formAccept @0x47223c`：chain 0 `submit-url -> system[ci]`，payload
    `cp /etc/passwd /tmp/edimax_full_proof` 得到 exec-confirmed。它只被 CVE
    名称核对标为 `name_only`（匹配到其他 Edimax 型号的 formAccept 漏洞），
    不能据此说它就是当前型号的新 CVE。
- **dynamic_crash 的 5 个函数**：`formL2TPSetup`（L2TPUserName，1024B）、
  `formPPTPSetup`（pptpUserName，2048B）、`stainfo`（interface，200B）、
  `mp`（command，512B）、`formStaDrvSetup`（rootAPmac，1024B）。
- `formStaDrvSetup` 的 CVE-2026-10127 是已知命令注入；这次自动队列把它
  归到 `rootAPmac -> sprintf[bof]` 并在 1024B 崩溃，没有自动打出命令执行。
  因此“静态 keep+有 queue”不等于“自动动态一定复现该 CVE 的正确利用链”。

## 结论

1. **全量候选池静态规则运行成功**：140 个候选里 138 个分析完成，32 个 keep，
   生成 63 条 dynamic_queue；2 个是 IDA 反编译失败而不是无链。
2. **CVE 核对**：4 个 keep 命中 NVD 的 model/version 文本匹配，其中
   `stainfo` 的匹配描述与函数、参数和 command injection 完全对应。
3. **动态完整跑完 63 条**，对照组全健康；2 条/2 个函数得到动态命令执行确认：
   `stainfo`、`formAccept`。其中**只有 `stainfo` 同时与当前型号/版本的
   CVE-2026-12808 文本匹配**，因此这是本例最强的一条端到端证据：
   危险函数候选收集 → 静态 keep → CVE 文本核对 → 动态 exec-confirmed。
4. 其余 model/version 匹配（setWAN、wiz_5in1_redirect、formWlSiteSurvey）
   在本轮默认载荷下未确认，不能写成“不存在”；2 个反编译失败候选也未被
   静态评估。静态全量只是候选池，不是权威漏洞全集。

动态原始证据：
[stainfo dynamic.json](evidence/2026-12-20-edimax-full-static/edimax_stainfo_dynamic.json)、
[formAccept dynamic.json](evidence/2026-12-20-edimax-full-static/edimax_formAccept_dynamic.json)。
