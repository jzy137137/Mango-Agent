# API 驱动固件分析 Agent Pilot（Edimax BR-6478AC V2 / CVE-2026-12806）

日期：2026-12-31

本次目标：验证“工具 + DeepSeek API”能否从**固件解包**开始，经过静态 Study、CVE 映射、模型生成 probe、**accepted adapter 自动发现**、VM 动态验证，独立产出有证据的结论。结论：**pilot 跑通；accepted adapter 自动发现已接入；堆溢出崩溃与命令注入 marker 两种路径均验证；IDA MCP 仍作为人工前置条件，VM sudo/运行资产仍需预先准备。**

## 1. 新增入口和工具

- [firmware_agent.py](../mango/tools/firmware_agent.py)：`FirmwareAgent` 编排器，实现
  `unpack → binary → static_scan → cve_mapping → study → probe → adapter → dynamic → report`。
- 未提供 `--adapter` 时，`stage_adapter` 调用 [new_firmware_pipeline.py](../mango/dynamic/new_firmware_pipeline.py)
  的 `StagedDiscoveryAgent → AdapterComposer → AutoRepairLoop`，只停在 accepted adapter；
  同时补上了远端 `copy_host_file` 目录的 `--allow-host-source` 白名单。
- [http_probe_runner.py](../mango/dynamic/http_probe_runner.py)：在 Linux VM 上通过 accepted
  runtime adapter 启动服务，发送 control/trigger HTTP 请求，记录响应、健康检查和进程日志。
- `agent.py autopilot`：用户入口。
- 已有 [study_pipeline.py](../mango/tools/study_pipeline.py) 的无链模型回退继续可用；CVE 函数
  若 0 链，会自动调用模型并记录 `model_fallback`。
- CVE 描述来自本地 `data/nvd.sqlite3`；模型负责从 NVD 描述提取结构化映射，再生成最小 probe。
  工具负责校验、执行和判定，模型不直接宣布漏洞。

## 2. 试跑命令

```powershell
$env:MANGO_VM_SUDO_PASSWORD = '<VM 用户的 sudo 密码>'
python -X utf8 agent.py --config config.json autopilot `
  --outdir runs\autopilot-edimax-pilot `
  --firmware D:\chatgpt\cross-fw\edimax\BR6478ACV2_v1.23.zip `
  --ssh-target vboxuser@192.168.56.101 `
  --ssh-key runs\pilot-vm\id_ed25519 `
  --remote-workdir /home/vboxuser/mango-autopilot/pilot-edimax `
  --cve CVE-2026-12806 `
  --chain-engine auto
```

不传 `--adapter` 时会自动发现；也可以继续显式传 `--adapter` 跳过发现，或用
`--no-adapter-discovery` 禁止自动发现。
`MANGO_VM_SUDO_PASSWORD` 只从环境变量读取，不写入 `job.json`、报告或证据。

## 3. 试跑结果

### 3.1 解包与静态

| 阶段 | 结果 |
|---|---|
| VM 解包 | 上传 `BR6478ACV2_v1.23.zip`，VM 上 `unzip` + `binwalk -e`，找到 `squashfs-root` |
| 本地 rootfs | 815 个普通文件/目录；105 个 symlink/特殊项未解到 Windows（不影响本次二进制和页面） |
| 自动识别二进制 | `rootfs/bin/webs`，SHA-256 `8dccd5230765576d34a3b79fcf2d5955e732892a78b3e016c4f4ca79c3a09958` |
| 多扫描器 | `sink + credentials`，得到 **141** 个 source-sink 候选 |
| CVE 映射 | `CVE-2026-12806` → `formWlSiteSurvey` @ `0x48b538`，`/goform/formWlSiteSurvey`，参数 `selSSID`，buffer overflow，高置信度 |
| 映射校验 | `selSSID` 在二进制中命中；完整 endpoint 字符串不是字面量（由 NVD 描述和 handler 名称给出），记录为 `endpoint_literal_in_binary=false` |
| Study | `keep`，10 条链，2 条 dynamic queue，5 次模型请求；`state_status=completed` |
| 模型 probe | `POST /goform/formWlSiteSurvey`，`done=1&selSSID={payload}&selChan=1`，`long_a` 2048B；control 为短 SSID |
| adapter 自动发现 | `edimax_boa_webs_bootstrap_auth`：1 轮修复、2.2s、0 次模型调用；`auto_hints_used=false`；support profile/runtime profile 辅助；自带 `admin:1234` 认证 |

> 本次映射函数的静态 Study 提取出了链，因此没有触发“0 链模型回退”分支。该分支在
> `tests/test_study.py` 和合成样例中单独验证过：0 链时模型返回带引用的候选假设，不改变 keep。

### 3.2 动态验证

使用 accepted adapter 在 qemu-mipsel 的临时 rootfs 中启动 `/bin/webs`，每个用例独立启动服务：

| 用例 | 结果 |
|---|---|
| `control`（`done=1&selSSID=testssid&selChan=1`） | 请求后服务仍健康，`GET /` 返回 1402B 页面；无崩溃日志 |
| `trigger-1`（2048B `selSSID`） | 请求后连接被拒；日志 `caught SIGSEGV, dumping core in /tmp`、`qemu: uncaught target signal 6 (Aborted) - core dumped` |
| `trigger-2` | 同上，SIGSEGV |
| `trigger-3` | 同上，SIGSEGV |

判定：**`dynamic_crash_confirmed`**（3/3 trigger 崩溃，control 健康）。

证据：
- [result.json](evidence/2026-12-31-autopilot-edimax-pilot/result.json)
- [report.md](evidence/2026-12-31-autopilot-edimax-pilot/report.md)
- [CVE 映射](evidence/2026-12-31-autopilot-edimax-pilot/cve-mapping.json)
- [模型生成的 probe](evidence/2026-12-31-autopilot-edimax-pilot/probe.json)
- [动态原始结果](evidence/2026-12-31-autopilot-edimax-pilot/dynamic/results.json)
- [动态判定摘要](evidence/2026-12-31-autopilot-edimax-pilot/dynamic/summary.json)
- [Study 报告](evidence/2026-12-31-autopilot-edimax-pilot/static/48b538/report.md)
- [多扫描结果](evidence/2026-12-31-autopilot-edimax-pilot/multi-scan.json)
- [自动发现的 accepted adapter](evidence/2026-12-31-autopilot-edimax-pilot/adapter-discovery/accepted-adapter.json)
- [adapter 发现结果](evidence/2026-12-31-autopilot-edimax-pilot/adapter-discovery/result.json)
- [adapter 修复轨迹](evidence/2026-12-31-autopilot-edimax-pilot/adapter-discovery/repair.json)

## 4. 本次仍需要人工/外部准备的边界

1. **IDA GUI + MCP**：当前 pilot 需要先用 IDA 打开对应 `.idb` 并启动 MCP（`Ctrl+Alt+M`），
   且数据库 SHA-256 必须与目标 ELF 一致。`autopilot` 不会自动启动/修复 IDA 数据库。
   - 试跑中曾尝试无界面 `idat` 自动启动 MCP，但脚本阻塞 IDA 主线程，MCP 请求超时；改为
     GUI 会话并处理 IDA 的数据库修复确认后正常。
2. **accepted runtime adapter 已自动发现**：本次 `auto_hints_used=false`，独立从
   staged discovery/Composer/AutoRepairLoop 得到 accepted adapter。当前 pipeline 仍使用了仓库内
   SHA-verified support profile 和 runtime profile 辅助（`profile_assisted=true`）；完全不使用
   support/runtime profile 的冷启动尚未验证。
3. **VM 准备**：SSH key、sudo 密码、`qemu-mipsel-static`、mtdblock donor 文件和目标
   support/runtime profile 仍由环境准备；pilot 通过 SSH + `MANGO_VM_SUDO_PASSWORD` 调用。
4. **模型输出**：CVE 映射和 probe 是模型候选，必须经过工具校验和动态证据确认；本次 endpoint
   字面量不存在，说明不能只靠字符串命中判断映射。
5. **测试范围**：只验证了一个 CVE 函数；不能据此宣称所有 CVE 或所有固件已自动覆盖。

## 5. 验证

- 新增 `tests/test_firmware_agent.py`：CVE 映射校验、probe 校验、动态判定、自动识别二进制、
  adapter auth/host-source 解析、编排器构造。
- 全量测试：**953 tests OK（skipped=10）**。

## 6. 下一步

1. 按当前约定，IDA MCP 自动启动暂不做；保留“IDA GUI + MCP 已运行”的前置检查。
2. 扩展到多 CVE / 多候选；无链函数走 `model_fallback`，验证模型回退在真实固件上的产出。
3. 再试一个没有现成 support/runtime profile 的固件，验证纯 discovery + repair 的 adapter 发现。
4. 把 TEW818、Linksys MBE7000/MX6200 加入同一 pilot，比较自动化完成率、人工介入次数和耗时。

## 7. 附加测试：CVE-2026-12807（命令注入 marker 路径）

为验证不同漏洞类型，复用已解包的 Edimax rootfs 再跑一次，仍然不提供 `--adapter`：

- CVE：`CVE-2026-12807` → `setWAN` @ `0x46a9dc`，`/goform/setWAN`，参数
  `pppUserName/pptpUserName/L2TPUserName`，类型 command injection。
- 静态 Study：`keep`，27 条链，2 条 dynamic queue，6 次模型请求。
- adapter 自动发现：`edimax_boa_webs_bootstrap_http`，1 轮、1.8s、accepted。
- 模型 probe：`POST /goform/setWAN`，`wanMode=2&pppUserName={payload}`；
  payload 为 `$(touch${IFS}/tmp/edimax_cve_2026_12807_marker)`；
  control 为 `wanMode=2&pppUserName=safe_control_user`；expected=marker。
- 动态验证：3/3 trigger 创建 marker，control 正常，判定 **`dynamic_marker_confirmed`**。

证据：
- [CVE-2026-12807 result.json](evidence/2026-12-31-autopilot-edimax-cve12807/result.json)
- [CVE-2026-12807 report.md](evidence/2026-12-31-autopilot-edimax-cve12807/report.md)
- [CVE-2026-12807 probe.json](evidence/2026-12-31-autopilot-edimax-cve12807/probe.json)
- [CVE-2026-12807 dynamic results](evidence/2026-12-31-autopilot-edimax-cve12807/dynamic/results.json)
