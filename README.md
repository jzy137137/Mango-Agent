# Mango + IDA 固件候选路径审查 Agent

## 目录结构

- `agent.py`、`launcher.py`、`setup_model.py`：命令行与交互入口（原命令不变）。
- `mango/core`：链 schema、证据账本、组件识别、凭据。
- `mango/analysis`：静态切片、污点/传播、端点和网页参数映射、源/汇目录。
- `mango/rules`：keep/rules、函数级聚合、评审状态和 verdict。
- `mango/evaluation`：CVE 适用性、AC15 truth 和基准评估。
- `mango/dynamic`：动态验证、路由探测、BOF、planner、报告、可达性和 PoC 辅助。
- `mango/observation`：服务观察、登录/日志观察、离线观察包和档案。
- `mango/tools` / `mango/checks`：批处理/插件/扫描适配器与独立快速验证脚本。
- `tests/`：全部单元测试；`docs/`：设计与验证记录（含旧 main 保留的 `FLOW.md`、`单Agent与工具路由开发设计.md`）。
- `data/`、`examples/`、`ida_scripts/`、`plugins/`、`surface_scan/`：资源与插件。
- `NOTICE.md`、`requirements.txt`：许可证说明与 Python 依赖；旧 main 的 `agent_layer/` 源码保留在 `archive/main-pre-reorg` tag 和 Git 历史中。

## 静态分析三条线（先看流程图）

完整图文说明：[`docs/STATIC_THREE_LINES.md`](docs/STATIC_THREE_LINES.md)

静态部分不是单一流水线，而是三种证据来源：

```mermaid
flowchart LR
    E["目标 ELF + IDA 数据库"] --> R["① 规则线<br/>确定性规则"]
    E --> B["② 大工具线<br/>外部完整工具 / 联网检索"]
    E --> S["③ 小工具线<br/>Agent 本地 IDA 查询"]
    R --> O["keep / review / demoted / filtered / unresolved"]
    B --> P["外部候选 / 链 / 报告"]
    S --> Q["supported / contradicted / insufficient"]
```

| 线 | 谁驱动 | 看什么 | 入口 |
|---|---|---|---|
| ① 规则线 | 确定性规则，无模型也可跑；无链时可回退模型 | 链是否达到 keep / review / demoted / filtered/无链候选假设 | `study`、`batch --method study` |
| ② 大工具线 | 外部完整工具，可选联网/外部检索 | 一次性给出候选、链或报告 | `review`、`explore --allow-mango`、`analyze`、插件、CVE 核对 |
| ③ 小工具线 | LLM Agent 按证据缺口选工具 | 某个函数的输入、传播、校验、可达性证据 | `review`、`explore`、`batch` |

说明：

- “大工具”在当前 main 中对应 Mango 外部工具、插件完整工具和离线 CVE 名称核对；**独立在线 Web 搜索尚未内置**，如果通过外部插件接入，只能作为线索，不能单独当代码证据。
- 三条线可以单独使用，也可以组合；规则线的 keep 不依赖模型。无链回退模型只生成候选假设，不改变 keep/dynamic_queue 的确定性判定。
- 更详细的 Mermaid 流程图、代码位置和命令对照见 [`docs/STATIC_THREE_LINES.md`](docs/STATIC_THREE_LINES.md)。

规则线的链引擎可用 `--chain-engine auto` 做证据门控升级：
`statement` 有链就保持，无链才回退 `hybrid`。说明见
[`docs/2026-12-19-链引擎自动路由.md`](docs/2026-12-19-链引擎自动路由.md)。

### 无链模型回退

当 `study` 的确定性链提取得到 **0 条链**，且配置了 `llm_base_url`、`llm_model`
和可用 API key 时，会在 `keep` 判定之后自动调用一次模型回退分析：

- 模型只读取本次 Study 已收集的伪代码、端点、认证和断点证据；
- 输出 `function_role`、带语句引用的 `candidate_hypotheses` 与 `missing_evidence`；
- 写入 `report.json` 的 `model_fallback` 和 `report.md` 的「模型回退分析」章节；
- 每次回退计一次 `model_requests`，审计文件为
  `model-fallback-request-*.json`、`model-fallback-response-*.json`、
  `model-fallback-validated-*.json`、`model-fallback-error-*.json`；
- **不会改变** `keep`、`dynamic_queue` 或 `review` 的确定性结论；模型输出仍是待人工/动态验证的候选假设。

开关：默认在模型已配置时启用，未配置则自动 `skipped`；`--no-model-fallback` 可关闭；
配置项 `model_fallback`（默认 `true`）和 `model_fallback_max_chars`（默认沿用
`max_evidence_chars`）可覆盖。`--model` 仍用于已有链的模型事实复核；无链回退不需要 `--model`。
引用未出现的语句时回退会失败并记录，不会中断静态报告。

### API 驱动固件分析（autopilot）

`autopilot` 把现有零件串成一个有状态的闭环：

```text
固件归档 → VM binwalk 解包 → 自动识别 web ELF → multi-scanner
→ NVD CVE 映射（模型）→ Study（含无链模型回退）→ probe（模型）
→ accepted adapter + VM 动态验证 → result.json / report.md
```

```powershell
$env:MANGO_VM_SUDO_PASSWORD = '<VM sudo password>'
python -X utf8 agent.py --config config.json autopilot `
  --outdir runs\autopilot-edimax-pilot `
  --firmware D:\chatgpt\cross-fw\edimax\BR6478ACV2_v1.23.zip `
  --ssh-target vboxuser@192.168.56.101 --ssh-key runs\pilot-vm\id_ed25519 `
  --cve CVE-2026-12806 --chain-engine auto
```

不传 `--adapter` 时，`autopilot` 会调用现有 `new_firmware_pipeline` 的
`StagedDiscoveryAgent → AdapterComposer → AutoRepairLoop` 自动发现 accepted adapter；
`--adapter` 可显式跳过发现，`--no-adapter-discovery` 可禁止自动发现。

前提：目标 `.idb` 已在 IDA 中打开且 MCP 已启动（`Ctrl+Alt+M`），IDA metadata 的 SHA-256
必须与自动识别出的 ELF 一致；动态阶段需要 SSH key、VM、`MANGO_VM_SUDO_PASSWORD` 和
可用的 support/runtime profile（由 pipeline 自动匹配）。模型只提出 CVE 映射和 probe；
执行、adapter 修复、崩溃日志和判定由工具完成。
首次 Edimax pilot 结果与证据见
[`docs/2026-12-31-API-Driven-Firmware-Agent-Pilot.md`](docs/2026-12-31-API-Driven-Firmware-Agent-Pilot.md)。
TEW818 新固件缺口测试与补齐后的阻塞型 DoS 闭环见
[`docs/2026-12-31-TEW818-Autopilot-Gap-Test.md`](docs/2026-12-31-TEW818-Autopilot-Gap-Test.md)。
Linksys MBE7000/MX6200 的 JNAP/Lua 缺口测试见
[`docs/2026-12-31-Linksys-Autopilot-Gap-Test.md`](docs/2026-12-31-Linksys-Autopilot-Gap-Test.md)。
补齐 JNAP 映射、Lua Study、probe/runner 与 API 自动发现 adapter 后的闭环结果见
[`docs/2026-12-31-Linksys-JNAP-Autopilot-Pass.md`](docs/2026-12-31-Linksys-JNAP-Autopilot-Pass.md)。
D-Link AQUILA PRO AI M60 1.20.B02 / CVE-2026-152164 的 AArch64 multipart autopilot 闭环见
[`docs/2026-12-31-M60-CVE-2026-152164-Autopilot.md`](docs/2026-12-31-M60-CVE-2026-152164-Autopilot.md)。
Linksys MX6200 1.0.14.216738 的 8086 端口与认证 seed 适配闭环见
[`docs/2027-01-01-MX6200-JNAP-Autopilot-Pass.md`](docs/2027-01-01-MX6200-JNAP-Autopilot-Pass.md)。
Tenda AC18 V15.03.05.19(6318) / CVE-2025-5606 的会话认证、安全 control 与命令注入闭环见
[`docs/2027-01-01-Tenda-AC18-CVE-2025-5606-Autopilot.md`](docs/2027-01-01-Tenda-AC18-CVE-2025-5606-Autopilot.md)。
Edimax BR-6478AC V2 的候选驱动完整链路验证（静态候选 → Study → CVE 复核 → adapter → 动态崩溃）见
[`docs/2027-01-01-Edimax-Candidate-Fullchain-Validation.md`](docs/2027-01-01-Edimax-Candidate-Fullchain-Validation.md)。
多固件候选驱动对比（Edimax、DIR-825、Tenda AC18、D-Link M32）见
[`docs/2027-01-01-Multi-Firmware-Candidate-Flow-Validation.md`](docs/2027-01-01-Multi-Firmware-Candidate-Flow-Validation.md)。

### 批量 CVE（autopilot-batch）

同一固件需要按多个 CVE 运行时，可用批量入口：

```powershell
python -X utf8 agent.py autopilot-batch `
  --outdir runs\autopilot-batch `
  --rootfs D:\path\to\rootfs --binary D:\path\to\rootfs\bin\httpd `
  --cves CVE-2026-155219,CVE-2025-5606 `
  --ssh-target vboxuser@192.168.56.101 --ssh-key runs\pilot-vm\id_ed25519 `
  --remote-rootfs /home/vboxuser/run-rootfs
```

也可以用 `--cve-file cves.txt`（每行一个 CVE，或用逗号分隔）。每个 CVE 的输出在
`cves/<CVE>/`，批量总表写入 `batch-result.json` 和 `batch-report.md`。
首个 CVE 成功后，后续 CVE 会复用已经接受的 adapter 和静态扫描结果；某个 CVE
失败会记录在 batch 结果里并继续后面的 CVE。

## 本地工具插件

可通过 `python -X utf8 agent.py plugin init <name>` 创建插件模板，使用
`python -X utf8 agent.py tools` 查看注册工具，或用
`python -X utf8 agent.py plugin test [name]` 校验清单和入口（不会运行插件代码）。

每个插件放在 `plugins/<name>/`，包含 `manifest.json` 和 Python 入口文件。
Agent 不经 shell 启动入口，通过 stdin 发送一条 `agent-plugin/1` JSON 请求，
并要求 stdout 返回一个 JSON 对象。Manifest 声明参数 schema、必填项、单工具调用预算和
1–300 秒超时；插件调用计入 Agent 的全局查询预算并写入证据日志。插件属于本地可执行代码，
仅加入可信插件。本仓库在 `plugins/dynamic/` 自带一个动态工具适配器，把
`validate`、`routes`、`bof`、`observe` 注册为 `plugin.dynamic.*` 工具；其它插件
仍应由使用者自行审核后再加入。

## 动态验证、路由、BOF 与观察（Linux + qemu）

动态执行需要 Linux、qemu-user（chroot 更好）和目标运行环境。AC15 在 qemu-user
下还需要先启动 `cfmd`、准备 `/proc`、`/sys`、LAN 地址和 NVRAM shim；这些是
目标环境前置条件，Mango 不代替安装。以下示例中的路径替换为实际路径：

> 可复用的 API profile 装配与动态触发验证步骤见
> [profile 装配 Playbook](docs/2026-12-25-api-profile-装配与动态验证-Playbook.md)。
> 数据模板在 `data/api-profile.template.json`；DIR-816L 2.06.B01 的
> `return_sources` / `object_dispatch_chains` 实例在
> `data/dlink-dir816l-api-profile.json`。engine 不包含厂商名或地址。
> 学到的动态触发配方统一在 `data/dynamic-trigger-recipes/*.json`
> （`python -X utf8 -m mango.dynamic.trigger_recipes`）；动态 planner 会按
> `dynamic_queue` 的 handler/source 自动附加 `recipe_hints`，并对带
> `request.executable=true` 的配方自动传 `use_recipes`（覆盖 path、auth 和
> pre-requests）。`agent.py dyn ... --use-recipes` 可显式使用同一路径。
> 配方/提示不是证据，仍要看实际动态结果。

```powershell
# 动态验证（也可用 study --dynamic 在静态完成后自动接上）
python -X utf8 agent.py dyn runs\study-xxx --rootfs D:\fw\squashfs-root --host 192.168.0.1 `
  --bootstrap /main.html --one-shot --cmd "touch /tmp/pwned" --check /tmp/pwned

# 动态 verdict 对 AC15 truth 函数的评测；--overlay 按链合并第二轮结果
python -X utf8 -m mango.evaluation.truth_dynamic runs\xxx\results\studies `
  --overlay runs\xxx\results\mutation-probe

# 三对照路由探测；--report 从 Study 目录读取端点，也可用 --path 显式列出
python -X utf8 agent.py routes D:\fw\squashfs-root\bin\httpd --rootfs D:\fw\squashfs-root `
  --host 192.168.0.1 --bootstrap /main.html --report runs\study-xxx

# BOF 最小崩溃长度阈值二分
python -X utf8 agent.py bof runs\study-xxx --binary D:\fw\squashfs-root\bin\httpd `
  --rootfs D:\fw\squashfs-root --host 192.168.0.1 --bootstrap /main.html `
  --only form_fast_setting_wifi_set --hi 1024

# BOF 精确偏移 / 返回地址寄存器可控性（gdb + qemu -g；需 root 和 gdb-multiarch）
python -X utf8 agent.py bof runs\study-xxx --binary D:\fw\squashfs-root\bin\httpd `
  --rootfs D:\fw\squashfs-root --host 192.168.0.1 --bootstrap /main.html `
  --only form_fast_setting_wifi_set --offset --lengths 200

# 动态观察：服务健康、静态资源一致性、服务日志，并生成离线观察包
python -X utf8 agent.py observe runs\study-xxx --binary D:\fw\squashfs-root\bin\httpd `
  --rootfs D:\fw\squashfs-root --host 192.168.0.1 --bootstrap /main.html `
  --pack runs\study-xxx\observation.zip
python -X utf8 agent.py observation verify runs\study-xxx\observation.zip

# 支持档案观察：先核对 ELF SHA-256，再按档案检查并生成 health.html
python -X utf8 agent.py observe runs\study-xxx --binary D:\fw\squashfs-root\bin\httpd `
  --rootfs D:\fw\squashfs-root --host 192.168.0.1 --profile ac15-httpd
# --profile auto 优先选择 data/observations 登记的观察（含 variant 档案）；
# 没有登记观察时按二进制 SHA-256 自动匹配服务档案
# 多个登记观察会分别执行，子报告在 observations/ 下，另生成汇总 health.html

# 一页动态报告：汇总服务健康/登录日志/动态验证/BOF/planner
python -X utf8 agent.py dynamic-report runs\study-xxx

# 动态前只读环境检查（供终端/页面按钮判断 ready，不启动目标）
python -X utf8 agent.py dyn-doctor runs\study-xxx \
  --binary D:\fw\squashfs-root\bin\httpd --rootfs D:\fw\squashfs-root \
  --host 192.168.0.1 --bootstrap /main.html

# 请求可达性：用 gdb 断点记录请求是否执行到 handler / 输入 getter / sink wrapper
python -X utf8 agent.py reachability runs\study-xxx
# 默认只查 no_crash/未验证链；--all 查所有链，--only 可按函数名过滤

# 隐藏 endpoint 发现：候选路径必须被 gdb 的 handler 断点命中才确认
python -X utf8 agent.py endpoint-discover runs\study-xxx --scan --rootfs D:\fw\squashfs-root --apply

# 静态 guard 字段补齐：对 no-crash 链尝试完整表单字段，结果单独写 guard-probe.json
python -X utf8 agent.py guard-probe runs\study-xxx

# 覆盖反馈：从最长 no-crash 载荷开始，只在 QEMU 覆盖增加时做长度倍增
python -X utf8 agent.py coverage-feedback runs\study-xxx --dfilter 0x8000..0xefce0

# 可选 LLM PoC 候选：模型只提议；候选值与拒绝原因写入 poc-assist.json/md
python -X utf8 agent.py poc-assist runs\study-xxx --only form_test --max-candidates 3
# 可选：再让 LLM 基于 propagation/reachability/coverage 证据给出 taint 判断
python -X utf8 agent.py poc-assist runs\study-xxx --only form_test --include-taint
# 可选：在 Linux+qemu 侧用隔离服务实际验证候选（不改 dynamic.json 判定）
python -X utf8 agent.py poc-assist runs\study-xxx --no-model --verify

# 对照两次动态观察：输入、档案、环境准备和观察结果
python -X utf8 agent.py envdiff runs\dir615-run-a runs\dir615-run-b `
  --out runs\dir615-envdiff.md --json runs\dir615-envdiff.json

# 从健康结果生成脱敏分享包；不包含 rootfs、源服务程序、宿主路径或原始离线包
python -X utf8 agent.py observation share runs\study-xxx\out -o runs\dir615-share.zip

# 确定性 planner：按 Study 状态自动调用 dyn，再按动态证据自动调用 BOF
python -X utf8 agent.py plan runs\study-xxx --binary D:\fw\squashfs-root\bin\httpd `
  --rootfs D:\fw\squashfs-root --host 192.168.0.1 --bootstrap /main.html `
  --offset
# 也可以在静态阶段结束后接着执行 planner（可选 --plan-offset 自动接精确偏移）
python -X utf8 agent.py study D:\fw\squashfs-root\bin\httpd --address 0x... --plan

# 离线 support-profile 观察：主机打包 -> VM 执行 -> 主机校验导入
python -X utf8 agent.py offline pack runs\study-xxx --profile ac15-httpd `
  --rootfs-tar D:\fw\ac15-rootfs-prepared.tar.gz -o observation-bundle.tar.gz
# VM 内：tar xzf observation-bundle-*.tar.gz; cd obs-*; ./run.sh --doctor;
#        sudo ./run.sh --out result.tar.gz
python -X utf8 agent.py offline attach runs\study-xxx result.tar.gz
# 可选：通过 VirtualBox guestcontrol 自动完成上传/执行/取回/导入
python -X utf8 agent.py offline auto runs\study-xxx --profile ac15-httpd `
  --rootfs-tar D:\fw\ac15-rootfs-prepared.tar.gz -o observation-bundle.tar.gz `
  --vm-config data\offline-vm.json
```

- 动态验证结果写入 `dynamic.json` / `dynamic.md`，同时刷新 `report.json` 的
  `dynamic_validation` / `dynamic`、`triage.json` / `triage.csv` 的
  `dynamic_verdicts` 和 `report.md` 的动态章节。`retry_on_error` 默认开启
  （命令注入链全部 no-crash 时按页面字段补全重打），可用 `--no-retry` 关闭。
- `ServiceSession.request()` 收到 HTTP 响应后仍会等最多 0.6 秒观察进程退出；
  否则响应后才发生的 SIGSEGV 会被误记成 no-crash（AC15 truth 重跑实测找回 4 个函数）。
- 路由探测的负对照按 `/goform/`、`/cgi-bin/`、`/cgi/` 和根路径分族生成；
  候选没有 HTTP 响应时如实写 `unknown`，不冒充 `handler`，也不冒充 `not-found`。
- `bof` 默认只测“多长开始崩”的阈值；`--offset` 用 gdb + cyclic 找 PC
  或返回地址寄存器（MIPS 的 `ra` / ARM 的 `lr`）被载荷覆盖的精确偏移。
  偏移命中不代表已经拿到 shell，也不代表完成利用；输出为 `bof-offset.json/md`。
- `observe` 只记录服务健康、响应字节与解包文件是否一致、服务日志和可配置的
  guest 日志文件；它是观察层，不改变安全判定。`observation verify/attach` 校验
  观察包清单、SHA-256 和 run_id；`--pack` 生成的包可用于离线转运。
- `observe --profile <名称|auto>` 会读取 `data/service-profiles/*.json`：先核对目标
  ELF 的 `elf_sha256`，再执行档案 `checks` 中的状态码、页面标记和解包文件摘要检查，
  写出 `health.html` / `health.md` / `health.json`，并把摘要写入 `report.json` 的
  `health` 字段和 `report.md` 的健康章节。档案模式由档案决定检查项；不指定
  `--profile` 时仍是原来的通用观察。Mango 自带 AC15 服务档案
  `data/service-profiles/ac15-httpd.json`，只覆盖服务启动后的网页健康与静态资源
  一致性，不代替登录、漏洞或整机结论。
- `data/observations/*.json` 登记了按构建和档案执行的动态观察。当前包括 DIR-816L A1
  的资源一致性和 DIR-615C2 的登录请求 + 系统日志观察。`--profile auto` 会优先用登记
  观察的档案（因此能选中 `variant` 档案），一个构建有多条登记观察时逐条在
  `observations/<id>/` 下执行并生成汇总；没有匹配的登记观察时仍回退到原来的档案
  摘要匹配。登录/日志结果包含通道自检、操作窗口和脱敏后的日志证据；探针值和
  `password=` / `login_pass=` 等敏感字段值在可分享产物中隐藏。
- `dynamic-report` 把已有的 `health.json`、`dynamic.json`、`bof*.json` 和
  `planner.json` 汇总成 `dynamic-report.html`/`.json`，只读已有产物，不重新执行或
  改变判定。支持档案观察和确定性 planner 完成后会自动刷新这份报告。
- `dyn-doctor` 是动态验证前的只读接口：检查 report、dynamic_queue、binary/SHA256、
  arch、rootfs、qemu runtime 和 Linux 平台，输出 `ready`、带 `required` 的 checks、
  `suggestions` 与可直接执行的 `next_command`。它不启动服务、不写 verdict；终端或
  页面据此决定「开始动态」按钮是否可点。
- `reachability` 把 gdb 断点命中的请求写到 `reachability.json` / `reachability.md`，
  并在动态报告里显示。它只证明请求执行到了地址，不证明污点到达 sink，也不改变
  现有动态判定；sink wrapper 地址来自静态元数据，未命中也不能反推 sink 未执行。
- `endpoint-discover` 从页面/JS 扫描出的 endpoint 池和 handler 名称候选里选择路径，
  只有 gdb 的 handler 断点命中才写入 `endpoint-discovery.json`；`--apply` 才把
  确认的路径写回 `report.json` 的 `endpoints`。HTTP 200 或无响应都不算命中。
- `guard-probe` 汇总同一函数多个 flow chain 的 guard：从 `sub_2BA8C` 字段名和
  `strcmp` 字面量生成表单字段候选，配合 BOF/CI 载荷重打 no-crash 链；结果只写
  `guard-probe.json`，不改 `dynamic.json` 的原 verdict。字段候选是 best-effort，
  没命中不证明没漏洞。
- `coverage-feedback` 用 QEMU exec trace 收集每个候选的 guest PC 集合，从最长
  BOF payload 做 2x 长度扩展，只有新增基本块才继续；结果写
  `coverage-feedback.json`。缺少 `-dfilter` 时 trace 会很大，CLI 要求显式提供。
- `dyn` / `plan` 的 `--max-payloads` 默认改为 6，覆盖内置静态模板（BOF 5 个、
  命令注入 6 个）。AC15 15 函数对照中，11 条 no_crash 里有 2 条在补测未使用的
  静态模板后变成崩溃，并把 BOF 阈值从“未命中”推进到可测量结果。
- `poc-assist` 是显式的可选步骤：只对 `dynamic_no_crash` / `dynamic_unverified`
  链调用已配置模型，要求最多 N 个有界候选；候选的参数名必须在现有 source/请求
  字段白名单内，长度受限，拒绝项记录原因。`--verify` 才实际执行，结果写到
  `poc-assist.json`（`crash` / `exec-confirmed` / `no-crash`），**不改写**
  `dynamic.json` 的链级 verdict，也不把模型建议当漏洞结论。模型连接失败时只记录
  `model_error`，不影响现有动态判定。`--include-taint` 复用同一证据包执行上下文
  taint 判断；`new_firmware_pipeline` 动态阶段后的默认 LLM 阶段也读取
  `chains[*].firmagent` 的 corpus 摘要，并写 `firmagent-assist.json`，但同样
  只提案、不改判定。验证记录与汇总见
  [FirmAgent 借鉴验证](docs/2026-12-18-FirmAgent借鉴验证.md) 和
  [动态准确率首测与差距](docs/2026-12-19-动态准确率评测与FirmAgent差距.md)。
- `new_firmware_runner` / `new_firmware_pipeline` 支持
  `--service-identity-record` 与 `--service-identity-gate`：前者在每次动态请求
  前记录 listener binary/SHA 收据，后者在身份不匹配或无法确认时阻断请求并返回
  `service-identity-failed`。两者都默认关闭；gate/record 开关已进入
  `run_conditions`，不同开关不会被判为 `same_verified`。实现和证据见
  [service identity 请求级门槛](docs/2026-12-29-Service-Identity-Request-Gate.md)。
- `mango.dynamic.reference_board` 提供固定 TinyEMU RV64 参考板的整机观察：
  `python -m mango.dynamic.reference_board --temu /path/temu --assets
  /path/diskimage-linux-riscv-2018-09-23 --out runs/reference-board.json`。
  它校验三个启动镜像的 SHA256，记录 emulator SHA、kernel/userspace/http
  三阶段、串口摘要和 conditions digest；这是 tier B 控制组，不是目标固件
  漏洞或 recall/precision 结论。TinyEMU 与镜像资产不随仓库提交；实现和证据见
  [TinyEMU RV64 参考板](docs/2026-12-29-Reference-Board-TinyEMU.md)。
- `MANGO_PROBE_ASSET_ROOTS` 提供受审计的 runtime probe 资产根时，
  `AutoRepairLoop` 可以把 probe 明确列出的 host assets（如 NVRAM shim / NVRAM
  数据）和 `start_process.env` 在调用 LLM 前确定性地合并到 adapter 并重试；
  资产路径必须对实际执行 adapter 的机器可见，SSH pipeline 不自动做跨机路径
  映射。结果标记为 runtime-assisted，不改变 strict/profile-assisted 口径。AC15 的
  端到端证据见
  [FirmCure runtime asset 注入](docs/2026-12-30-AC15-Runtime-Asset-Intervention.md)。
- `envdiff` 对两次动态观察给出三种结论：`same_verified`、`conditions_differ`、
  `unknown_conditions`；它核对程序摘要、档案摘要、运行时、rootfs 准备动作和观察
  结果。`observation share` 生成脱敏 ZIP（README、manifest、health.* 和日志证据），
  不打包原始健康文件夹或 rootfs。
- 离线包会包含 `data/observations` 和观察所需模块；从 Study 目录用目录形式的
  rootfs 打包时，`--profile auto` 也能选中登记观察对应的档案。使用 `--rootfs-tar`
  时仍须显式给 `--profile`。离线结果包现在也带回 `dynamic-report.*`（若已生成）。
- `plan` 是规则 planner，不调用模型：先执行尚未完成的动态验证，再根据
  `dynamic_crash` 的 BOF 链自动跑阈值；带 `--offset` 时再自动跑精确偏移。
  `study --plan` 是它的可选静态完成后入口，未加 `--plan` 时原有 study 流程不变。
- `offline pack` 把 rootfs、服务档案、离线资产/环境 setup 脚本、必要的 Mango
  模块闭包和结果校验清单打进 `mango-offline-bundle/1`。VM 侧 `run.sh` 需要
  root、对应架构的 `qemu-*-static` 和 binfmt_misc；脚本会恢复被 Windows
  归档丢掉的 ELF/脚本执行位，并校验每个文件的 SHA-256。返回结果包包含
  `health.json/md/html`、服务日志与清单；`offline attach` 只有在导出记录、
  `bundle_id`、`task_sha256`、`run_id` 和档案都匹配时才导入。
  `offline auto` 使用 VirtualBox guestcontrol，VM 密码来自配置中的
  `password_env`，不在仓库保存；配置里的 `root_command` 会加在 `./run.sh`
  之前，可设为 `["sudo","-n"]`（免密 sudo）或本地 sudo 包装脚本；配置示例见
  `data/offline-vm.example.json`。
- Agent 需要这些能力时可在 `python -X utf8 agent.py tools` 看到
  `plugin.dynamic.*` 工具；插件运行受 1–300 秒超时限制，长时间验证建议直接用
  上方 CLI。

## 终端使用

双击 start.cmd，菜单按“环境与配置、已有 Mango 结果审查、从固件或 ELF 开始、结果与退出”分组。原编号保留。

- **2**：输入自己的 Mango 结果 JSON 或输出目录，再查看候选。目录同时有 cmdi/overflow 结果时需选择文件。
- **3 / 4**：输入结果文件，查看候选清单，再选择编号（从0开始）；分别执行文件交接或模型 API 审查。不再固定 AC20 文件或第0项，回车取消。
- **7 / 8 / 9 / 10**：分别进行固件筛选、自主探索、批量分析、继续已有批次；目标路径由本次输入决定。

在 `请选择 / 输入命令>` 后也可以直接输入子命令，例如（替换成自己的实际路径）：

```text
list --results "D:\分析结果\cmdi_results.json"
review --results "D:\分析结果\cmdi_results.json" --candidate 2 --mode api
review --results "D:\分析结果\cmdi_results.json" --candidate 1 --mode handoff
batch "D:\固件目录\httpd" --focus cmdi --task "逐项检查命令注入" --max-candidates 5
```

输入 `help` 查看示例，`menu` 重显菜单，`0` 或 `exit` 退出。命令前可带 `agent.py` 或 `python -X utf8 agent.py`。路径或任务含空格时使用引号，Windows 反斜杠会保留。这里只运行 Agent 子命令，不是 PowerShell；不执行任意系统命令。

终端中的 `list` / `review` 必须显式提供 `--results`，`review` 还需 `--candidate`，避免隐式使用旧数据。直接在独立 PowerShell 调用 agent.py 的旧参数兼容性保留。

## 第一阶段新增：模型选择 Mango

在原有 `review` 命令增加 `--binary 'D:\ac20.extracted\httpd'`，显式绑定与候选结果和 IDA 相同 SHA256 的 ELF。API 和 handoff 模式均支持模型请求：

```json
{"action":"tools","requests":[{"tool":"mango","args":{"category":"cmdi","timeout_seconds":600},"reason":"补充静态候选分析"}]}
```

category 仅支持 cmdi/overflow，超时为正整数，上限由本地配置 `mango_max_timeout_seconds` 控制，当前为 3600 秒。推荐运行时长由 `mango_timeout_seconds` 控制，当前为 1800 秒；独立 `analyze` 命令省略 `--timeout` 时采用该默认值。模型只能在本地设定的上限内选择时长，不能修改上限、可执行文件、目标路径、输出路径或附加命令。每次审查默认最多一次 Mango 尝试（配置 max_mango_calls），同时计入总工具预算；resume 恢复已用次数。工具执行目录包含 invocation.json、run.log、status.json 和 Mango 原始结果；证据记录完整返回值。输出仍是待人工核验的静态候选。

模拟验证：`python -m unittest -v test_mango_tool test_agent`。模拟工具结果、真实 Mango 执行、真实模型决策以及漏洞结论核验是四个不同验收项。第二外部工具及统一外部 Agent 接口尚未实现。

真实小样例验证：`python verify_mango.py` 使用 C 盘 Mango 自带 simple/program，结果存入 runs/verify-mango-*。`python verify_mango.py --model` 使用已配置模型 API，由真实模型生成工具请求，并将真实候选结果交回模型总结；只发送官方样例结果。此入口不查询 IDA，不代表 httpd 全量分析或漏洞人工核验已通过。

## 第二阶段：不提供 Mango 告警的自主静态分析

### 批量检查与继续运行

批量模式先在本地枚举函数及配置的危险符号引用，按调用者函数去重，再逐项交给模型分析。不同危险符号的候选轮流调度，每项独立预算，不再由一条 CGI 线索消耗整个批次。整个过程不依赖 Mango 告警，也不启用 Mango。

```powershell
# 只在本地建立清单，不调用模型
python -X utf8 agent.py batch 'D:\ac20.extracted\httpd' --focus cmdi --collect-only

# 新建批次：自定义任务，本次最多处理5项，每项最多8轮、24次查询
python -X utf8 agent.py batch 'D:\ac20.extracted\httpd' --focus cmdi --task '批量检查命令注入，逐项核对输入来源、拼接、过滤和可达性' --max-candidates 5 --rounds-per-candidate 8 --tools-per-candidate 24

# 使用打印出来的实际运行目录继续，不重复已处理项
python -X utf8 agent.py batch-resume 'D:\chatgpt\mango-agent\runs\实际batch目录' --max-candidates 5

# 如总查询预算耗尽，可显式增加该批次上限；调整记录会保留
python -X utf8 agent.py batch-resume 'D:\chatgpt\mango-agent\runs\实际batch目录' --total-tools 1024 --max-candidates 5
```

`--focus` 支持 cmdi、overflow、general。可重复使用 `--sink 名称` 覆盖默认危险符号清单，补充厂商自己的命令封装或内存操作函数。默认识别已配置的命名符号及其点前缀/导入别名，未知封装、被剥离的名称和无法解析的间接调用不保证覆盖。

本地配置默认：`batch_max_candidates=5`（每次运行处理数量，不丢弃剩余项），`batch_rounds_per_candidate=8`，`batch_tools_per_candidate=24`，`batch_discovery_tools=96`，`batch_total_tools=256`。CLI 参数可覆盖。总工具预算包含候选收集和逐项分析；每项自动获取的首次伪代码也计入预算，额外 SHA256 元数据核对不计为模型工具动作。总预算耗尽后不会把剩余项标记为已检查。显式增加总预算只继续待处理项，不会自动重新检查已耗尽自身预算的项。

清单保存在 `runs/batch-*/batch.json`，总报告为该目录的 `report.md` / `report.json`。每个候选有独立的 `candidates/Cxxxx/`，包含状态、模型请求、证据与详细报告。清单分别显示执行状态和风险结论；`completed` 仅表示生成了有效报告，`supported` 也只是静态风险假设，不是确认漏洞。整个批次 `completed` 仅表示发现清单已处理完，不表示全程序已覆盖。

### 离线 CVE 名称核对

可将 NVD 2.0 年度 `.json.gz` 包、NVD/CVE JSON 或 ZIP 数据建成本机 SQLite 索引。年度包可以直接放在同一目录，不必手动解压；构建过程逐条读取 CVE，避免把整年的解压文件一次性装入内存。数据库默认放在 `data/nvd.sqlite3`，不会提交进 Git。请先准备好数据文件，再运行：

```powershell
# 首次建立/更新本地索引；source 可为单个 JSON/ZIP 或包含数据文件的目录
python -X utf8 agent.py cve-db-build 'D:\漏洞数据\nvd-json'

# 对已有批次补做核对
python -X utf8 agent.py cve-verify 'D:\chatgpt\mango-agent\runs\batch-实际目录'
```

当默认索引已经存在时，新建批次和继续批次会在静态分析结束后自动生成 `cve-verification.md/json`，并在总报告中加上链接。也可从启动菜单“模块 4：结果”手动构建索引或核对旧批次。索引里需要有 NVD 2.0 `vulnerabilities`、旧 NVD `CVE_Items` 或 CVE List 5.x 记录；本命令负责建索引，不负责下载 NVD 数据。使用其他位置的索引时，可在 `cve-verify` 中传 `--db`。

此步骤只按候选函数名及已映射路由名查 CVE 描述。`possible_match` 表示发现名称重合，需人工确认产品、版本、接口和漏洞机制；`no_name_match` 只表示名字未命中，绝不代表“新漏洞”。它不改变静态分析结论，也不验证固件版本是否受影响。

短点前缀函数的引用可能是导入跳板间的顺序流，采用启发式分离并保存于 `discovery.filtered_references`，原始引用响应仍保留。发生网络错误或按 Ctrl+C 后，可继续同一目录；已落盘的工具证据和已完成候选会保留。模型连接失败默认最多额外重试2次（`llm_connection_retries`，允许0–3），不增加逻辑决策轮次或重放已完成的 IDA 查询，网络事件单独记录。

启动菜单 **9** 创建命令注入批次，可输入任务和本次候选数量；**10** 继续原批次。API 分析会使用已配置模型服务及相应静态证据外发授权；`--collect-only` 全程本地。

### 开放线索探索

先在 IDA 打开同一 ELF 并开启插件。在项目目录运行：

```powershell
python -X utf8 agent.py explore 'D:\ac20.extracted\httpd' --focus cmdi --mode handoff
```

这个入口不读取 config.json 中的旧 Mango 结果。它校验 ELF 与 IDA 的 SHA256，获取首批函数和字符串，输出 `runs/explore-*/next_request.json`。模型可继续请求分页函数列表 `functions(offset,count)`、分页字符串 `string_page(offset,count)`、字符串搜索、引用、调用关系与反编译；分页每次最多 100 条。每次 IDA 工具执行前重新核对数据库身份。handoff 模式沿用 `resume --response` 交接方式，不自动调用模型 API。

需要使用已配置的外部模型时，改为 `--mode api`。这会发送选取的函数、字符串、引用及伪代码证据到配置中的模型服务；使用该方式需要获得相应数据外发授权。默认不启用 Mango，只有显式增加 `--allow-mango` 才提供该工具。`--focus` 可选 cmdi、overflow、general。也可通过启动菜单 **8** 使用 API 模式。

默认最多 6 轮模型决策、16 次工具请求（包含初始两次目录查询）。返回格式沿用 finish 协议，并增加 `findings` 列表。每个候选包括 title、address、status、evidence、missing_evidence；证据编号必须对应成功工具返回。证据不足或预算耗尽不会变成“整个程序安全”的结论。

`explore` 也可使用 `--task '任务描述' --max-rounds 12 --max-tools 48` 自定义本次任务及预算，limits 保存在状态中，handoff 恢复沿用该预算。这个入口适合自由探索，多候选覆盖优先使用 batch。

本地真实 IDA 接口验证：`python -X utf8 -m mango.checks.verify_ida 'D:\ac20.extracted\httpd'`。这是固定查询的工具测试，不调用外部模型，不执行 Mango，也不代表模型自主分析或漏洞判断已经通过。

代码、配置、日志与结果位于 `D:\chatgpt\mango-agent`。复用 C 盘已安装 Mango 的 Python 3.11 环境；本项目只使用 Python 标准库，不需要安装额外依赖。

本项目是借鉴 ClearAgent 迭代工具调用、LATTE 二进制语义分析和 IRIS 告警审查思路的工程原型，不是这些论文的完整复现。

## 首次使用

1. 在 IDA Pro 8.3 中打开本次目标 ELF 对应的数据库，等待分析完成。反编译需要可用的对应架构 Hex-Rays 反编译器。
2. 按 `Ctrl+Alt+M` 启动之前安装的 MCP 插件。本项目适配现有插件的 `http://127.0.0.1:13337/mcp` JSON-RPC 接口，而非任意新版 MCP 服务。
3. 双击 `start.cmd`，先选择 1 检查环境；审查已有 Mango 结果时选择 2 输入结果路径，批量自主分析选择 9 输入 ELF 路径。
4. 自动模式需要配置 API；只有 ChatGPT 产品名称或网页版登录不能配置这个独立程序。

## 两种运行方式

### API 自动模式：完整 Agent 循环

编辑本机 `config.json`，填入提供方的 API Base URL（通常到 `/v1`，不要填到 `/chat/completions`）和模型名。接口需要支持 Chat Completions 协议。程序使用普通 JSON 决策协议，不依赖服务商的 function calling。

双击 `configure.cmd`（或启动菜单 6）打开本地配置窗口。DeepSeek 官方接口已填入 `https://api.deepseek.com`，默认模型为当前官方文档列出的 `deepseek-flash`。API Key 在窗口中隐藏输入，保存时使用当前 Windows 用户的 DPAPI 加密，密文存放在项目 `secrets/api-key.dpapi`；不会写入 JSON 配置和报告。不要把密钥发送到聊天或提交代码仓库。程序也支持优先从 `MANGO_AGENT_API_KEY` 环境变量读取密钥。

"保存并测试连接"只发送一个简单 JSON 连通性提示，测试结果写入 `runs/model-connection.json`。真实审查需要随后从菜单 4 选择结果文件及候选后启动。

本次使用的 IDA 数据库副本在 `D:\chatgpt\mango-agent\ida-workspace\httpd.idb`，可以在 IDA 中打开副本后按 Ctrl+Alt+M。原目录里有上次未正常关闭留下的未打包文件，因此本次没有执行恢复覆盖原分析的操作。

自动模式会向你配置的模型服务发送选中的 Mango 候选结果及相关 IDA 伪代码。配置提供方后再使用此模式。

PowerShell 示例：

```powershell
Set-Location D:\chatgpt\mango-agent
$agentPython = 'C:\Users\hp\Documents\Codex\2026-11-03\new-chat\work\mango-pyenv\Scripts\python.exe'
& $agentPython agent.py doctor
& $agentPython agent.py list
& $agentPython agent.py review --candidate 0 --mode api
```

Agent 首先获取危险调用所在函数，再由模型选择查询调用者、被调用者、字符串引用等。默认最多 6 轮模型决策、16 次只读工具请求。代码文本被视为不可信数据；只允许白名单查询，不执行模型返回的代码或命令。

### 文件交接模式：无 API 时分步运行

```powershell
& $agentPython agent.py review --candidate 0 --mode handoff
```

程序连接 IDA 获取初始代码，创建 `runs/<时间-编号>/next_request.json`。把文件中的任务、证据交给你使用的模型，把模型返回的 JSON 保存为本地 `response.json`，然后运行：

```powershell
& $agentPython agent.py resume 'D:\chatgpt\mango-agent\runs\实际运行编号' --response 'D:\chatgpt\mango-agent\response.json'
```

模型要求补充函数时，resume 实际调用 IDA，保存证据并刷新 next_request.json；收到结束结论时生成最终报告。这个模式包含人工传递步骤，不等同于已经完成独立自动模型连接。

模型决策格式（示意）：

```json
{"action":"tools","requests":[{"tool":"function_at","args":{"address":"0x498890"},"reason":"确定汇点调用所属函数"}]}
```

结束格式：

```json
{"action":"finish","status":"insufficient_evidence","summary":"尚未确认输入设置入口。","evidence":[{"id":"E0001","claim":"请填写该实际证据支持的具体观察"}],"missing_evidence":["输入写入入口及过滤逻辑"],"next_steps":["继续核对相关引用"]}
```

证据编号必须对应实际成功的工具返回。程序验证编号存在，语义是否成立仍需人工审查。

## 分析新 ELF

### 先从已解包固件里筛选 ELF

双击 `start.cmd`，选择菜单 **7**，粘贴已经解包的固件目录。
程序列出前 10 个 ELF 的分数、架构、角色和评分依据，并把完整排序保存到
`runs/scan-*/ranking.json`。在排序列表中输入序号，会调用现有 Mango 命令注入分析；
直接回车则返回菜单。Mango 的结果可继续通过 `review --results` 交给 DeepSeek 和 IDA 审查。

命令行也可以只运行排序，不需要模型或 IDA 连接：

```powershell
& $agentPython agent.py scan 'D:\ac20.extracted' --top 10
```

输入必须是解包后的文件系统目录。默认跳过大于 40 MB 的文件，可用 `--max-size 100`
调整。排序使用导入函数、HTTP/CGI 字符串等特征，分数表示审查优先级。
ELF 扫描与打分代码来自同门的 [hhd-yry/fwmap](https://github.com/hhd-yry/fwmap)，
固定版本 `2c9a17b9708faf3e35bc551bca99d7a9fdb49805`，原样保存在 `fwmap_scan/`，
附上游 MIT 许可证。评分不能代替数据流和可达性验证。

```powershell
& $agentPython agent.py analyze 'D:\ac20.extracted\httpd' --category cmdi --timeout 600
```

输出写入 D 盘 runs/mango-tool-*。成功后使用 `review --results '实际目录\cmdi_results.json'`。overflow 模式改为 `--category overflow` 和 `overflow_results.json`。review/explore 前先在 IDA 打开同一二进制；程序强制核对 SHA256，不一致会停止。独立 analyze 命令不依赖 IDA。

## 输出文件

- `mango-original.json`：本次输入的原始 Mango 结果副本。
- `state.json`：候选、IDA 元数据、所有观察、模型决策与当前状态。
- `evidence/E*.json`：独立保存的完整只读工具响应，提示词中的代码可能被截断，原始证据保留。
- `model-round-*.json`：API 模式的模型决策。
- `model-request-*.json`、`model-response-*.json`：API 模式发送的消息及原始模型正文（不含认证请求头）。
- `next_request.json`：下一轮模型请求，用于文件交接及审计。
- `events.jsonl`：运行事件记录。
- `report.json`、`report.md`：审查报告。

结论状态：supported（静态证据支持风险）、contradicted（存在反证）、insufficient_evidence（证据不足）。不自动称为已确认漏洞；静态 review 结论不替代动态验证，动态结果另行记录。Mango 原始排名不变，不解释为概率。

## 验证

`tests/test_agent.py` 使用本地模拟 IDA 与模型端点验证真实 HTTP 协议、主动补充证据和报告输出；模拟测试不代表 AC20 已完成实际模型审查。

```powershell
& $agentPython -m unittest discover -s tests -p "test_*.py"
```

## 当前边界

支持一个 ELF 的候选路径审查或有界自主静态分析，不保证全程序覆盖；不自动解包固件，不训练模型，不实现跨程序 NVRAM 或动态库汇点自动生成。动态验证、路由探测、BOF、planner 和离线观察需要额外的 Linux + qemu 目标环境，默认不自动安装或配置该环境；动态观察只记录现象，BOF 阈值本身不是精确偏移，`--offset` 只证明 PC/返回地址寄存器是否被 cyclic 载荷覆盖，均不自动升级为漏洞或利用结论。Mango 分析和审查分别留痕。工具失败、模型失败和未完成任务都不会变成“没有漏洞”的结论。
