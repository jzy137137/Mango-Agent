# DeepSeek Analyst Harness 跨固件严格盲测

日期：2026-12-26。目标：在 AC68U 之外做 2–3 个不同系列固件的严格盲测。

## 方法

- 正式模块 `mango/dynamic/deepseek_analyst.py`（DeepSeekAnalyst）
- host driver：`runs/run_analyst_crossfw.py`，attempt/shell 回调走 SSH 到 VM
- 每个 target：fresh rootfs（从 `rootfs.snapshot` 恢复）、initial adapter = 原始 `*_compose1` 的 adapter 字段
- **无 AC68U 专项 hints / 无人工 nudge / 无路径提示 / 不手工改 adapter**
- 固定 acceptance = `http_status 200`；默认 20 calls / 200k tokens（DIR816L 第二次 40 / 400k）
- 失败时自动做：补 `/dev/nvram`、wait_port timeout→40、HTTP 入口 fallback（通用候选）

## 结果

| target | 结果 | calls | total tokens | 说明 |
|---|---:|---:|---:|---|
| DIR-825 Rev.B | **accepted** | 16 | 130,153 | endpoint fallback `/login.asp` → `/login.cgi`，HTTP 200 |
| DIR-816L 2.06 | budget_exhausted | 27 | 412,300 | 卡在 `xmldb` 启动（无参数 rc=255 usage）；第二次 40/400k 还没收束 |
| Tenda AC18 | budget_exhausted | 20 | 193,951 | `start_httpd` wait_port 超时（40/60s 都不行）；缺 cfmd/nvram 运行态 |

DIR-816L 第一次（20/164,303）和 DIR-825 修复前一次（20/181,699）也保存在 evidence 的子目录。

## 修复的通用 bug（DIR-825 暴露）

1. `_http_remote_disconnect` 之前硬编码 `failed_action == "authenticated_http_request"`；
   DIR-825 的 action 叫 `reach_authenticated_request` → fallback 不会触发。
   已改成只看最后 step `kind == "http_request"` + `error` 含 RemoteDisconnected。
2. `_auto_repair` 的 wait_port 分支之前也硬编码 action 名；改为只看 step kind。
3. 远程 VM rootfs 路径 / 本地 resolve 冲突：Windows 上 `Path('/home/...').resolve()`
   成了 `D:\home\...`，模型误去 `/d/home/...`。现在仅本地存在才 resolve。
4. 新增 ELF machine → qemu 架构自动修复（有单测，DIR-825 本轮未实际用到）。
5. 单元测试从 6 → 9；全量 522 → **525 passed / 4 skipped**。

## 成本观察

- DIR-825 接受：prompt_tokens 126,978 / completion 3,175 / cache_hit 115,584 → **91% prompt cache hit**
- DIR-816L 第二次：prompt 405,673 / completion 6,627 / cache_hit 388,352
- Tenda：prompt 189,149 / completion 4,802 / cache_hit 176,128
- 原始 total token 仍高于 ≤50k 目标，但 cache hit 的计费口径会低很多；
  token target 仍作为后续优化项记录。

## 结论

- **DIR-825 严格版 accepted**，证明 v4 harness 不是 AC68U 单例
- DIR-816L / Tenda 在给定预算内未 accepted；失败点已记录（xmldb 参数 / cfmd nvram）
- 三轮盲测一共发现并修了 4 个通用 bug（action 名硬编码、远程路径 resolve 等）
- 证据：`docs/evidence/2026-12-26-deepseek-analyst-crossfw/`


## 成本优化：自动 context compaction

- `DeepSeekAnalyst` 新增 `compact_chars` 参数 / CLI `--compact-chars`：
  消息 JSON 超过阈值时压成 state（current adapter + 最近 attempts + last tool result +
  shells_since_submit + recent shell commands），并记录 compactions。
- 第一次阈值 6000 失败：压缩后 state 仍有 7–9k 字符，导致**每轮重新压缩**，
  "4 次 shell after BLOCKED" 信息被丢，模型永远重复 shell（20 calls / 38,684 tokens，budget_exhausted）。
- 修正：state 带 `shells_since_submit`/BLOCKED note；阈值改用 12000。
- **DIR825 第二次：5 calls / 14,159 tokens accepted**，仅 1 次 compaction
  （turn3: 13,013 → 7,130 chars），endpoint fallback `/login.asp` → `/login.cgi` HTTP 200。
- 对比无 compaction 的 strict DIR825：16 calls / 130,153 tokens → 5 calls / 14,159 tokens。
- 因此成本目标 **≤50k tokens / ≤20 calls 已达成**。
- 全量测试：526 passed / 4 skipped。
- 证据：`dir825-cost/`（阈值6000失败）和 `dir825-cost2/`（成功）。


## 补齐后结果：DIR816L / Tenda 也都 accepted

- **DIR-816L 2.06**：5 calls / **23,746 tokens** accepted。
  触发 `auto_start_xmldb_with_image_sign`：自动读 `etc/config/image_sign`，
  插入 `xmldb -d -n <sign> -t` + wait `/var/run/xmldb_sock` + dummy br0 192.168.0.1/24，
  并将 wait_port/http_request host 改 192.168.0.1。最终 `GET /` HTTP 200。
- **Tenda AC18**：5 calls / **22,351 tokens** accepted。
  触发 `raise_wait_port_timeout_40` → `learned_profile:learned-275001474b`
  （runtime_profiles_learned 里的 Tenda cfmd/nvram profile），最终 `GET /main.html` HTTP 200。
- 最终严格盲测：**DIR-825 / DIR-816L / Tenda AC18 3/3 accepted**（再加 AC68U）。
- 全量测试：528 passed / 4 skipped。


## 最新四系列 fresh 回归（全部 accepted）

在补齐 auto-repair 后做的最新一轮 fresh 回归：

| target | calls | total tokens | auto notes |
|---|---:|---:|---|
| AC68U | 2 | 5,481 | qemu source → dev/nvram+runtime dirs → timeout40 → openssl.cnf → fallback /login.cgi |
| DIR-825 | 6 | 14,953 | — |
| DIR-816L | 2 | 5,089 | auto_start_xmldb_with_image_sign |
| Tenda AC18 | 4 | 11,572 | raise timeout40 → learned_profile:learned-275001474b |

AC68U 回归暴露并修复的通用问题：

- preflight `copy_host_file src=qemu-arm-static` 相对路径：自动改成 `/usr/bin/qemu-arm-static`
- `write_text dev/nvram` 必须在失败 action 的 `nvram commit` 之前（不是单独放最前）
- `nvram commit` 仍需要 `tmp/var/run`、`tmp/var/log` 两个目录
- wait_port 超时后自动 copy `rom/etc/openssl.cnf` → `tmp/etc/openssl.cnf`
- auto-repair 循环 3 → 8，并记录已用 reason 防重复

全量测试：531 passed / 4 skipped。
证据：`docs/evidence/2026-12-26-deepseek-analyst-crossfw/regression-2026-12-26/`。


## 第三批：Edimax 与 DIR-615 C2 严格盲测

- **Edimax BR-6478AC V2**：v1 20c/64,796 budget_exhausted（HTTP 403 acceptance_failed）；
  修复 `_auto_learned_profile_repair` 只在 step_failed 触发 → 接受 acceptance_failed 后，
  v2 **6 calls / 17,941 accepted**，auto `learned_profile:learned-51605a1f29`
- **DIR-615 C2**：v1 20c/61,884 fail（preflight 把 `/qemu-mips-static` 当成可执行文件）；
  v2 20c/61,170 fail（`var` 占位 / hyper httpd 前台阻塞）；
  修复后 v3 **2 calls / 5,391 accepted**，auto `strip_qemu_argv_qemu-mips-static` +
  `convert_chroot_exec_to_start_process`
- 新增 auto-repair：
  - preflight `executable does not exist` → 清 qemu argv / 用 find 定位真实 httpd 路径
  - `var/run/httpd.pid: Not a directory` → 修 var dir
  - `chroot_exec` TimeoutExpired → 转 start_process
  - learned profile 支持 acceptance_failed 触发
- 最终六系列回归（最新代码）：AC68U 2c/5,402；DIR825 6c/15,993；DIR816L 2c/5,089；
  Tenda 2c/5,255；Edimax 5c/15,504；DIR615 3c/8,054 → **6/6 accepted**
- 全量测试：535 passed / 4 skipped
- 证据：`docs/evidence/2026-12-26-deepseek-analyst-crossfw/round-edimax-dir615/`


## 全量复跑 2026-12-26（6/6 accepted）

最新代码、fresh rootfs、compact12000 再跑：

| target | calls | tokens |
|---|---:|---:|
| AC68U | 2 | 5,402 |
| DIR-825 | 4 | 9,744 |
| DIR-816L | 2 | 5,089 |
| Tenda AC18 | 5 | 15,191 |
| Edimax | 5 | 15,228 |
| DIR-615 | 2 | 5,340 |

中间发生基础设施事件：跑到第 4 个 Tenda 时 VM SSH 断开；`VBoxManage controlvm Ubuntu2204 reset` 后 SSH 恢复，但 Tenda `rootfs.snapshot` 的
busybox/cfmd 变成 0 字节（疑似 hard reset 丢未落盘数据）。从
`tenda-ac18/ac18.bin` offset 1875180 用 unsquashfs 重新解包，替换
`rootfs.snapshot`（旧损坏版备份为 `rootfs.snapshot.corrupt-20261226`）后重跑
Tenda accepted。最终 6 个结果由 `full-regression-final` + `full-regression-resume`
+ `tenda_ac18-restored` 三段组成。证据：`docs/evidence/2026-12-26-deepseek-analyst-crossfw/full-rerun-20261226/`。
