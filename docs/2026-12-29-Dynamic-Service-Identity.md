# service identity 进入新固件动态结果（第八轮）

日期：2026-12-29。第七轮把 expected binary path/SHA 放进了 init probe wait；
这一轮把它接入真实动态流水线的 session 边界，作为服务身份收据。

> 后续更新：第 11 轮已加入请求级 gate 与 per-request receipt，见
> `docs/2026-12-29-Service-Identity-Request-Gate.md`；第 12 轮已取得 DIR-615
> 真实 httpd listener 正例。下面保留第 8 轮当时的边界记录。

## 这轮实现了什么

### 1. verify_listener_identity

新增公开 API：

```text
verify_listener_identity(
    rootfs, *,
    port, host="",
    expected_binaries=None,
    expected_binary_sha256=None,
    fresh_listener=False,
    baseline=None,
    snapshot=None,
    scan=None,
)
```

行为：

- 复用 `prepare_wait_conditions`，从 rootfs 解析 expected binary 路径并计算 SHA；
- 构造 port 条件；
- 从当前 runtime snapshot 查找匹配 listener；
- 返回：
  - `verified`: true/false；如果无期望 binary 或 /proc 不可用则为 null；
  - `expected_binaries` / `expected_binary_sha256`；
  - `matched` listener identities；
  - snapshot 摘要。

### 2. 从 pipeline/adapter 收集期望 binary

新增 `expected_service_binaries(rootfs, binary, adapter)`：

- 加入 pipeline `--binary` 对应的 rootfs-absolute path；
- 加入 adapter 里所有 `start_process` 的绝对 argv[0]；
- 只做候选集合，不强行把某个 shell/daemon 认定为唯一服务。

### 3. 写入三个动态入口结果

`new_firmware_runner` 的三个真实运行入口都计算并附带
`service_identity`：

- `run_new_firmware`：使用 adapter 执行时的 runtime snapshot；
- `run_new_firmware_with_repair`：AutoRepairLoop accepted 后、进入 dynamic
  之前，对当前 live service 做一次身份检查；
- `run_new_firmware_live`（SSH 主路径）：服务可达后做身份检查；后续每次
  crash/service restart 也会再记录一份 `service_restarts[*].service_identity`。

该字段会进入新的研究/流水线结果。服务身份现在是默认记录，而不是只在
init probe 中。

## 这轮没有做什么

- **没有把它变成动态请求的强制 gate**：`verified=false` 不会阻止请求，
  也没有在每条 HTTP 请求前逐次校验。
- **没有在每条动态链/record 上重复写 identity**：目前是 session 级字段和
  restart 级字段。
- **没有在真实固件上拿到 listener 正例**：M32 真实探针仍未出现目标 listener；
  身份匹配的正反例目前由单元测试验证。

## 验证结果

- Windows 全量：`Ran 837 tests / OK (skipped=6)`；
- VM（POSIX）定向：`126 tests / OK`；
- 单测覆盖：
  - expected binaries 与 SHA 同时匹配/不匹配；
  - rootfs 内 symlink 解析后的路径与 SHA；
  - pipeline binary + adapter start_process 候选合并；
  - wait 条件的 `--wait-binary` 透传仍通过；
- 6 case 未重跑；本轮改动没有进入 `case_runner` / `auto_loop` 的执行路径。

## 仍然缺什么

1. **第 8 轮结束时不是 gate**：当时 service identity 是证据字段，不是动态
   请求的强制门槛；第 11 轮已加入 opt-in gate。
2. **第 8 轮结束时不是 per-request**：一次 session 级检查无法覆盖服务中途
   crash/restart 后新进程的每条请求；第 11 轮已加入 per-request gate。
3. **proxy/反代身份**：nginx、代理、FastCGI 等情况下，listener owner 可能
   不是后端业务二进制；需要把“前端 listener”与“后端处理进程”区分定义。
4. **第 8 轮结束时还没有真实 listener 正例**：第 12 轮已用 DIR-615 现有
   accepted adapter/rootfs fixture 取得 `/sbin/httpd` listener 正例；该 fixture
   来自 profile-assisted v3，不是新的 strict benchmark。
5. **conditions digest**：init probe 配置与 wait 约束仍未完整进入 canonical
   conditions。
6. 仍无 PID1/PID namespace；网络接口/sysctl/kernel 状态未清理。
7. tier B 仍没有 reference board/qemu-system 执行层。
8. 第 8 轮结束时 FirmAgent 尚未开始；第 9 轮已新增 coverage-guided request
   corpus fuzzer，LLM taint/PoC 仍未开始，详见
   `docs/2026-12-29-FirmAgent-Corpus-Fuzzer.md`。

证据：

- `docs/evidence/2026-12-29-dynamic-service-identity/windows-full-test.log`
- `docs/evidence/2026-12-29-dynamic-service-identity/vm-targeted-tests.log`

下一轮应把 service identity 变成动态请求的门槛（尤其是 crash 归因和
restart 后），并开始为 tier B 做参考板/qemu-system 控制组；同时需要尽快
启动 FirmAgent 的 fuzzing/taint 主流程。
