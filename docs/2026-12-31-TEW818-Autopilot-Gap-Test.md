# TRENDnet TEW-818DRU 1.0.14.6：autopilot 新固件缺口测试

日期：2026-12-31  
目的：用与 Edimax 不同厂商、不同运行时的 TEW818 测试当前 `agent.py autopilot`，找出还缺哪些能力。  
结论：**缺口测试后，已补上稀疏 CVE 映射、raw HTTP/DoS probe 和阻塞型 DoS 判定；TEW818 CVE-2025-2958 已完成完整 autopilot 闭环（`dynamic_dos_confirmed`）。**

## 1. 执行了什么

### 1.1 完整 autopilot（CVE-2025-2958）

输入：`D:\chatgpt\cross-fw\tew818\rootfs`、`httpd`（IDA 已打开 `httpd.idb`）、远端
`/home/vboxuser/tew818-run-rootfs`、`--cve CVE-2025-2958`，不提供 adapter。

结果：

- 多扫描器：source-sink overflow **160**、cmdi **41**；
- CVE 映射：**失败**，报错 `CVE mapping endpoint must be a non-empty string`；
- NVD 描述只写：`/usr/sbin/httpd`、unknown functionality、denial of service；没有函数名、
  端点、参数；
- 模型返回的映射缺少 endpoint，未进入 Study/动态阶段。

证据：
- [cve-map-request.json](evidence/2026-12-31-autopilot-tew818-gap/cve-mapping-failure/cve-map-request.json)
- [cve-map-response.json](evidence/2026-12-31-autopilot-tew818-gap/cve-mapping-failure/cve-map-response.json)
- [job.json](evidence/2026-12-31-autopilot-tew818-gap/cve-mapping-failure/job.json)
- [multi-scan.json](evidence/2026-12-31-autopilot-tew818-gap/cve-mapping-failure/multi-scan.json)

### 1.2 TEW818 adapter 自动发现

单独运行 `new_firmware_pipeline` 的 discovery → Composer → AutoRepair（`stop_after_adapter=True`），
不依赖 IDA。逐步结果：

| 尝试 | 发现 | 结果 |
|---|---|---|
| v1 | `/sbin/rc` staged facts | `fact_stage_failed`：`staged_facts_max_tokens=700` 模型输出截断 |
| v2（staged facts 8000） | 通过 | 修复 3 轮失败：`/sbin/rc` 无子命令、80 端口超时、HTTP 断连；60k token 预算耗尽 |
| v3（+ runtime profile + composer 8000） | 通过 | Composer 输出截断（`adapter_composer_max_tokens=2000`） |
| v4（composer 8000） | 通过 | **accepted**：2 轮修复、34.5s、1 次模型调用、33,030 tokens；`auto_hints_used=false` |

v4 accepted adapter：`tew818_httpd_nvram_bootstrap`

- dummy 接口 `br0 192.168.10.1/24`；
- `/usr/sbin/httpd`，`QEMU_SET_ENV=LD_PRELOAD=/lib/libnvram_shim.so`；
- 等待 `192.168.10.1:80`；
- `GET /login.cgi?langSelection=en`、`GET /lan.asp`，Basic `admin:admin`。

证据：
- [accepted adapter](evidence/2026-12-31-autopilot-tew818-gap/adapter-discovery-v4-accepted/accepted-adapter.json)
- [accepted result](evidence/2026-12-31-autopilot-tew818-gap/adapter-discovery-v4-accepted/result.json)
- [v2 失败修复轨迹](evidence/2026-12-31-autopilot-tew818-gap/adapter-discovery-v2-failed/result.json)

> 口径：TEW818 远端 rootfs `/home/vboxuser/tew818-run-rootfs` 已预装 NVRAM shim；
> proposed adapter 原本包含从该 rootfs 复制 shim 的步骤，accepted 版本在预装 rootfs 上修复时
> 移除了这些 copy_host_file 步骤，只保留 qemu copy。**原始未准备 rootfs 的冷启动仍需验证。**

## 2. 本次修复的通用能力

1. `firmware_agent` 的 adapter discovery 默认提高：
   - `staged_facts_max_tokens` 至少 8000；
   - `adapter_composer_max_tokens` 至少 8000。
2. 新增 TEW818 runtime profile（`mango/dynamic/runtime_profiles.py`）：
   - 识别 `usr/sbin/httpd + sbin/rc + usr/lib/libnvram.so + wrt54g-linux`；
   - 提供 NVRAM shim host assets、dummy `br0 192.168.10.1/24`、直接启动 httpd、
     `192.168.10.1` 监听地址、Basic `admin:admin` 请求提示。
3. 新增 `adapter_host_port()`：从 accepted adapter 的 `wait_port/http_request` 推导目标
   host/port；`http_probe_runner` 不再固定 `127.0.0.1:80`。
   - Edimax 自动 adapter → `127.0.0.1:80`
   - TEW818 自动 adapter → `192.168.10.1:80`
4. 测试：
   - `tests/test_runtime_profiles.py` 增加 TEW818 profile 识别测试；
   - `tests/test_firmware_agent.py` 增加 host/port 推导断言。
   - 全量测试：**959 tests OK（skipped=10）**。

## 3. 缺口测试当时仍缺的能力（1–3 已补，见第 5 节）

以下记录的是缺口测试当时的发现；补齐后的结果和证据见第 5 节。

1. **稀疏 NVD 描述的映射回退（已补）**
   - CVE-2025-2958 的 NVD 文本没有函数/端点/参数；
   - 需要：读取 NVD 引用（VulDB、Google Doc、PoC）、抓取/解析公告或 PoC，或允许
     `--mapping-file`/人工种子；不能要求每个 CVE 都有结构化函数映射。
2. **原始 HTTP 请求/PoC 支持（已补）**
   - 该类 PoC 是畸形原始请求（`GET /b000...`），不是表单映射；
   - 当前 `validate_probe` 只允许 POST + `{payload}` 表单模板；
   - 需要 raw request/PoC ingestion、socket-level probe、非标准 method/path 支持。
3. **阻塞型 DoS 的动态判定（已补）**
   - CVE-2025-2958 不是 SIGSEGV/marker，而是持有一个连接后服务阻塞；
   - 当前 `classify_dynamic` 只识别 `dynamic_crash`、`dynamic_marker`、`dynamic_no_crash`；
   - 需要并发连接/超时/恢复检测，例如 `dynamic_blocked` 或 `dynamic_dos_confirmed`。
4. **无 runtime profile 的冷启动**
   - 没有 TEW818 profile 时，模型修复 3 轮后预算耗尽，未发现 `/sbin/rc start` 或
     NVRAM shim/br0 组合；
   - 需要自动 profile 学习/从历史 accepted adapter 提取运行时配方，或提高并分段使用
     repair 预算。
5. **未准备 rootfs 的 NVRAM host assets**
   - 需要验证 proposed adapter 的 shim 复制步骤在原始 rootfs 上是否能保留并成功；
   - 目前 v4 accepted 步骤依赖远端预装 shim。
6. **IDA MCP 仍为人工前置**：按用户要求不自动启动；但新固件测试仍需要在 IDA 中打开
   对应 `.idb` 并启动 MCP。

## 4. 建议的下一步

1. 优先补 `raw_cve_probe`/reference ingestion 和阻塞型 DoS 分类；
2. 增加 `--mapping-file` 作为外部 CVE 映射的兜底入口，先打通 TEW818 的静态 Study 和动态
   raw request，再逐步自动化映射；
3. 用原始 TEW818 rootfs 验证 NVRAM shim host assets 的冷启动方案；
4. 把 TEW818 runtime profile 纳入后续回归，但继续探索无 profile 的自动学习。

## 5. 补齐后的完整验证

补齐后执行：

```powershell
$env:MANGO_VM_SUDO_PASSWORD = '<VM sudo password>'
python -X utf8 agent.py autopilot `
  --outdir runs\autopilot-tew818-v3 `
  --rootfs D:\chatgpt\cross-fw\tew818\rootfs `
  --ssh-target vboxuser@192.168.56.101 --ssh-key runs\pilot-vm\id_ed25519 `
  --remote-rootfs /home/vboxuser/tew818-run-rootfs `
  --remote-workdir /home/vboxuser/mango-autopilot/pilot-tew818-v3 `
  --cve CVE-2025-2958 --chain-engine auto
```

结果：

| 阶段 | 结果 |
|---|---|
| 多扫描 | 181 候选（160 overflow + 41 cmdi） |
| 稀疏 NVD 映射 | 第一次结构化映射失败；回退读取本地 `CVE-2025-2958.txt` + 90B `.poc`，模型产出 `blocking_dos`、endpoint `/b000000000000000.00000000`、`health_path=/`、`hold_seconds=3.0`、高置信度 |
| Study | `skipped`（raw/DoS CVE 没有映射的函数地址） |
| probe | raw request 90 字节，`mode=blocking_dos` |
| adapter 自动发现 | `tew818_httpd_login_page_reachability`，**3 轮、53.9s、accepted**；`auto_hints_used=false`；runtime profile 辅助 |
| 动态验证 | 3/3 用例：`health_before` 200；持有原始连接期间并发健康请求 **TimeoutError**；关闭连接后 `health_after` 恢复 200；**`dynamic_dos_confirmed`** |

补齐内容：

1. `load_cve_references()` + `validate_raw_cve_mapping()`；
2. 本地 `data/cve-references/`（TEW818 公开参考文本 + 90B PoC）；
3. `stage_cve_mapping` 稀疏 NVD 回退，`stage_probe` raw probe 物化；
4. `http_probe_runner` 增加 `blocking_dos` / `raw_http` 模式；
5. `classify_dynamic` 增加 `dynamic_dos_confirmed`；
6. 测试：raw 映射、参考加载、阻塞 DoS 判定；**959 tests OK（skipped=10）**。

证据：
- [result.json](evidence/2026-12-31-autopilot-tew818-dos/result.json)
- [report.md](evidence/2026-12-31-autopilot-tew818-dos/report.md)
- [raw probe.json](evidence/2026-12-31-autopilot-tew818-dos/probe.json)
- [CVE-2025-2958 mapping](evidence/2026-12-31-autopilot-tew818-dos/cve-mapping.json)
- [dynamic results](evidence/2026-12-31-autopilot-tew818-dos/dynamic/results.json)
- [accepted adapter](evidence/2026-12-31-autopilot-tew818-dos/adapter-discovery/accepted-adapter.json)

剩余限制：IDA MCP 仍需人工启动；TEW818 runtime profile 与远端预装 NVRAM shim 仍依赖环境；
完全无 runtime profile、未准备 rootfs 的冷启动仍待后续验证。
