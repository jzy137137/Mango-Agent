# 期望服务身份校验：listener 路径与 binary SHA（第七轮）

日期：2026-12-29。第六轮已经把 wait 收紧为 fresh listener，并记录 owner
身份，但没有强制 listener 必须属于期望服务。这一轮补上 expected listener
binary 的路径与 SHA 校验。

## 这轮实现了什么

### 1. wait 条件支持 expected_binaries

`wait_for_runtime` 的 port 条件新增：

- `expected_binaries`：rootfs 内绝对路径集合；
- `expected_binary_sha256`：期望的 binary SHA 集合。

匹配规则：

- listener 必须是 fresh（若设置了 `fresh_listener`）；
- port/address/protocol 必须匹配；
- 如果给了 expected paths，则至少一个 owner 的 target binary 路径必须在集合里；
- 如果给了 expected SHA，则至少一个 owner 的 binary SHA 必须在集合里；
- 同时给了 path 与 SHA 时两者都要满足，不能用“同端口但别的二进制”通过。

匹配结果仍写入 `matched_listeners`，其中保存 inode、owner PIDs、start time、
target binary 和 binary SHA，便于后续证据审计。

### 2. InitRuntimeRunner 自动计算期望 binary 身份

新增 `prepare_wait_conditions(rootfs, conditions)`：

- 对每个 port 条件默认设置 `fresh_listener=true`；
- 读取 `expected_binaries` 路径；
- 用 rootfs 内的路径解析（含 symlink）找到实际文件；
- 把解析后的 rootfs-absolute 路径追加到 `expected_binaries`；
- 计算文件 SHA256，写入 `expected_binary_sha256`。

因此期望 SHA 不是从主机随便传入，而是来自本次 probe 的目标 rootfs。

### 3. 从 pipeline 自动推导目标 binary

新增 `service_binary_paths(rootfs, binary)`：

- 把 pipeline 的 `--binary` 转成 rootfs 内绝对路径，例如
  `/home/.../rootfs/usr/sbin/httpd` → `/usr/sbin/httpd`。

AutoRepairLoop 新增 `service_binaries` 参数，并把它与 adapter 中
`start_process` 的根路径 argv 一起作为 expected binary candidates。

本地 pipeline 由 `run_new_firmware_with_repair` 传入；SSH pipeline 用
`remote_rootfs` 和远端 binary 路径做同样的字符串转换。远程 init probe
（`_make_remote_init_probe`）会通过 `--wait-binary` 把这组路径送给 VM CLI。

### 4. 未提供期望 binary 时的行为

若无法推导出 expected binaries，port wait 仍要求 fresh listener，但不做
binary 身份过滤。这个 fallback 是显式的，避免因为路径无法推导而完全不能等
服务启动。

## 验证

- Windows 全量：`Ran 835 tests / OK (skipped=6)`；
- VM（POSIX）定向：`124 tests / OK`；
- `test_init_runtime` 覆盖：
  - 端口匹配但 target binary 不同 → 不满足；
  - path 与 SHA 同时匹配才满足；
  - path/SHA 之一不匹配 → 不满足；
  - rootfs 内 expected binary 的 SHA 计算；
- `test_repair_loop` 覆盖 adapter start_process 与 pipeline target binary
  进入 wait 条件；
- `test_new_firmware_pipeline` 覆盖 remote wait flags 的 `--wait-binary`；
- `test_new_firmware_runner` 覆盖 rootfs-relative target path 转换；
- 6 case 未重跑；本轮改动没有进入 `case_runner` / `auto_loop` 路径。

## 仍然缺什么

1. **第 7 轮结束时 expected identity 还没有进入动态 HTTP 请求裁决**：第 8 轮
   已把 `service_identity` 记录到三个 new_firmware 动态入口和 restart 记录，
   但当时尚不是请求级 gate；第 11 轮已加入请求级 gate，详见
   `docs/2026-12-29-Service-Identity-Request-Gate.md`。
2. **期望 binary 列表可能不完整**：pipeline 只给一个 target binary，adapter
   若通过 shell、symlink、多进程 wrapper 启动，listener owner 的 target argv
   可能不同；当前从 adapter 的 `start_process` argv 收集候选，但不保证覆盖
   所有间接启动。
3. **没有跨 proxy/ingress 的身份**：如果请求经过 nginx 转发到后端服务，
   listener owner 可能不是目标后端，需要协议/转发层身份。
4. **condition digest 还没有记录 wait 的 expected/fresh 语义**：probe 配置
   与 wait 约束仍未进入 canonical conditions。
5. **第 7 轮结束时真实固件 listener 正例还未构造**：第 12 轮已用 DIR-615
   现有 accepted adapter/rootfs fixture 验证 `/sbin/httpd` listener 与 SHA 匹配；
   M32 真实探针仍没有目标 listener，且该 DIR-615 fixture 不是新的 strict
   benchmark。
6. 还没有 PID1/PID namespace、网络接口/sysctl/kernel 状态清理。
7. tier B 仍无 reference board/qemu-system 执行层。
8. 第 7 轮结束时 FirmAgent coverage fuzzing + LLM taint/PoC 尚未开始；第 9/10
   轮已分别加入 corpus fuzzer 与 LLM taint/PoC 接入。

证据：

- `docs/evidence/2026-12-29-expected-service-identity/windows-full-test.log`
- `docs/evidence/2026-12-29-expected-service-identity/vm-targeted-tests.log`

下一轮应把 service identity 接入动态请求层，补一个真实 listen 正例；
同时为 tier B 做第一块参考板/qemu-system 控制组。
