# TRENDnet TEW-818DRU 1.0.14.6：autopilot 新固件缺口测试

日期：2026-12-31  
目的：用与 Edimax 不同厂商、不同运行时的 TEW818 测试当前 `agent.py autopilot`，找出还缺哪些能力。  
结论：**自动 adapter 发现可以工作（需 runtime profile 和足够 token 预算）；但完整 CVE 自动闭环尚未打通。**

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
   - 全量测试：**954 tests OK（skipped=10）**。

## 3. 还需要的能力

1. **稀疏 NVD 描述的映射回退**
   - CVE-2025-2958 的 NVD 文本没有函数/端点/参数；
   - 需要：读取 NVD 引用（VulDB、Google Doc、PoC）、抓取/解析公告或 PoC，或允许
     `--mapping-file`/人工种子；不能要求每个 CVE 都有结构化函数映射。
2. **原始 HTTP 请求/PoC 支持**
   - 该类 PoC 是畸形原始请求（`GET /b000...`），不是表单映射；
   - 当前 `validate_probe` 只允许 POST + `{payload}` 表单模板；
   - 需要 raw request/PoC ingestion、socket-level probe、非标准 method/path 支持。
3. **阻塞型 DoS 的动态判定**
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
