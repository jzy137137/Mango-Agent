# 外部工具检索报告

- 查询：`firmware static analysis`
- 能力：`static_analysis`
- 离线索引：17 个工具

> 仅作工具发现线索：`recommendation_only=true`、`install_allowed=false`、外部内容不可信；不下载、不安装、不执行，也不作为漏洞证据。

## 一、离线索引命中

| 工具 | 能力 | 为什么推荐 |
|---|---|---|
| firmware-auditor | static_analysis, binary_hardening, filesystem_hygiene, rootfs_audit, sbom | matched query/capability terms: firmware, static, analysis, static_analysis |
| EMBA | firmware_analysis, static_analysis, vulnerability_scan, reporting, firmware_unpack | matched query/capability terms: firmware, static, analysis, static_analysis |
| Semgrep | source_static_analysis, pattern_matching, taint_analysis, rule_scan | matched query/capability terms: static, analysis, static_analysis, firmware |
| CodeQL | source_static_analysis, data_flow, taint_analysis, queries | matched query/capability terms: static, analysis, static_analysis, firmware |
| Ghidra | decompile, disassemble, static_analysis, headless, xrefs, call_graph, scripting | matched query/capability terms: static, analysis, static_analysis |
| Joern | source_static_analysis, code_property_graph, data_flow, queries | matched query/capability terms: static, analysis, static_analysis |
| radare2 | disassemble, static_analysis, xrefs, call_graph, scripting, json_output | matched query/capability terms: static, analysis, static_analysis |
| Rizin | disassemble, static_analysis, xrefs, scripting, json_output | matched query/capability terms: static, analysis, static_analysis |

## 二、联网检索统计

- 来源：github, web
- 每个来源的最多查询数：2
- 短查询：`{"github": ["firmware static analysis", "binary static analysis tool"], "web": ["firmware static analysis tool github", "binary static analysis tool github"]}`
- 请求：web=0 次（计费 0 次），github=0 次；缓存命中 web=2、github=2
- 预估费用：约 ¥0.0
- 过滤：2 条（generic_aggregator_page=1, github_non_tool_page=1）

## 三、新候选（索引外，26 个）

| 名称 | 来源 | 链接 | 证据 | 说明 |
|---|---|---|---|---|
| cmu-sei/pharos | github_search | https://github.com/cmu-sei/pharos | 1755★ · C++ · 2026-12-21T18:53:59Z | Automated static analysis tools for binary programs |
| microsoft/binskim | github_search,web_search | https://github.com/microsoft/binskim | 868★ · C# · 2026-12-16T23:25:39Z | A binary static analysis tool that checks Windows PE, Linux ELF, and macOS Mach-O binaries for security and build config |
| ucsb-seclab/karonte | github_search | https://github.com/ucsb-seclab/karonte | 434★ · Python · 2026-11-02T14:13:41Z | Karonte is a static analysis tool to detect multi-binary vulnerabilities in embedded firmware |
| abenkhadra/bcov | github_search | https://github.com/abenkhadra/bcov | 153★ · C++ · 2026-08-16T23:50:04Z | Static instrumentation tool for efficient binary-level coverage analysis. |
| Fare9/KUNAI-static-analyzer | github_search | https://github.com/Fare9/KUNAI-static-analyzer | 147★ · C++ · 2026-11-21T19:23:51Z | Tool aimed to provide a binary analysis of different file formats through the use of an Intermmediate Representation. |
| M3rcuryLake/Nyxelf | github_search | https://github.com/M3rcuryLake/Nyxelf | 132★ · Python · 2026-12-03T12:32:19Z | Nyxelf is a highly effective tool tailored for analyzing malicious Linux ELF binaries, offering comprehensive support fo |
| iamtorsten/SherlockElf | github_search | https://github.com/iamtorsten/SherlockElf | 125★ · Python · 2026-12-06T09:20:24Z | SherlockElf is a powerful tool designed for both static and dynamic analysis of Android ELF binaries and dynamic iOS Mac |
| ergrelet/cpplumber | github_search | https://github.com/ergrelet/cpplumber | 90★ · Rust · 2026-12-08T08:59:35Z | Static analysis tool based on clang, which detects source-to-binary information leaks in C and C++ projects |
| FirmLens: Automated Static, Hardware-Rooted, and Dynamic HIL Vulnerability Analysis for Bare-Metal ESP32 Firmware | web_search | https://zenodo.org/records/22704969#1 | authority=4 · rerank=2.3676114082336426 | Published September 11, 2026   Version v1.0 # FirmLens: Automated Static, Hardware-Rooted, and Dynamic HIL Vulnerability |
| proteus-analyzer | web_search | https://pypi.org/project/proteus-analyzer/0.1.0/#files#1 | authority=4 · rerank=2.1176114082336426 | # PROTEUS Advanced zero-day static analysis engine built with Rust and Python Proteus is a high-performance malware anal |
| nusantarascan | web_search | https://pypi.org/project/nusantarascan/0.1.2/#security#1 | authority=4 · rerank=1.974863886833191 | # 🌏 NusantaraScan "An open-source binary analysis tool for modern security workflows." ## 🧠 Tentang Proyek NusantaraScan |
| pointblank-club/vestigo | github_search | https://github.com/pointblank-club/vestigo | 71★ · Python · 2026-11-30T12:34:48Z | An end-to-end pipeline for firmware analysis and cryptographic function detection. Static analysis (Ghidra), dynamic tra |
| GitHub - cn0xroot/IFDA: IoT Firmware Deep Analysis: Automated reverse engineering and vulnerability discovery for IoT firmware binaries. · GitHub - curl -XPOST localhost:8080/api/jobs/<id>/triage -H ' | web_search | https://github.com/cn0xroot/IFDA#2 | authority=3 · rerank=1.9359561502933504 | ### C. AI-assisted report analysis (optional) A static scan of a real firmware image easily produces tens of thousands o |
| Artifact - FirmCross: Detecting Taint-style Vulnerabilities in… | web_search | https://zenodo.org/records/18504712#1 | authority=4 · rerank=2.2894864082336426 | Published August 26, 2025   Version v2 # Artifact - FirmCross: Detecting Taint-style Vulnerabilities in Modern C-Lua Hyb |
| r2inspect | web_search | https://pypi.org/project/r2inspect/4.0.0/#1 | authority=4 · rerank=2.0383760929107666 | # r2inspect Advanced malware analysis tool powered by radare2 and r2pipe ## Overview r2inspect is a professional malware |

## 四、联网命中的已收录工具（1 个）

- firmware-auditor：web_search（https://github.com/RichJJ98/firmware-auditor#1）

## 五、能力卡（2 张）

- 统计：fetch 请求 0 次（计费），页面缓存命中 2，卡缓存命中 0；预估费用约 ¥0.0

### cmu-sei/pharos
- 链接：https://github.com/cmu-sei/pharos
- 摘要（rule）：The Pharos static binary analysis framework is a project of the Software Engineering Institute at Carnegie Mellon University. The framework is designed to facilitate the automated analysis of binary programs. It uses the ROSE compiler infrastructure developed by Lawrence Livermor
- 能力标签：static_analysis, decompile
- 许可证猜测：BSD
- 注意：rule-based summary from one fetched page; unverified external metadata；page content truncated to 4000 chars

### microsoft/binskim
- 链接：https://github.com/microsoft/binskim
- 摘要（rule）：BinSkim is a binary static analysis tool that checks compiler, linker, and other security-relevant characteristics of Windows Portable Executable (PE), Linux ELF, and macOS Mach-O files. Results use the Static Analysis Results Interchange Format (SARIF). Download the Microsoft.Co
- 能力标签：static_analysis
- 许可证猜测：unknown
- 注意：rule-based summary from one fetched page; unverified external metadata；license not detected from fetched page；page content truncated to 4000 chars

---
详细结构化结果见同目录 `tool-discovery.json`；联网结果仅作线索，接入前需要人工确认、沙箱验证。
