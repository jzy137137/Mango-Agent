# DIR-825 truth 2/4、命令类别/companion 与修复 fallback（Round 16）

> **Round 17 update**：加入 exact-length command payload 和 2 字符短 marker
> 搜索后，DIR-825 v11 truth 已达到 tested 4 / tp 3 / recall 0.75；新增命中
> `sub_413868`（8 字节 `';:>qc;#` → exec-confirmed）。本文保留 Round 16
> 2/4 的证据与修复过程。新结果见
> [Round 17 3/4](2026-12-28-DIR825-Truth-Recall-3of4-And-ExactLength-Payloads.md)。

日期：2026-12-28。

## 最终结果

- DIR-825 strict profile-less v10：
  - **accepted → dynamic_done，4 records / 2 positive**
  - metadata 全 blind；validator `ok=true / blind_evidence=true`
  - truth（`data/truth-dir825.json`）：`tested_truth=4 / tp=2 / fn=2 /
    recall=0.5 / precision=null`
  - 命中：
    - `sub_413C60` → `dynamic_confirmed`（`/set_sta_enrollee_pin.cgi`）
    - `sub_414134` → `dynamic_crash`（`/ntp_sync.cgi`）
  - 漏报：`sub_413868`、`set_basic_api`
- M32 strict profile-less v16（回归）：
  - 2 records / 2 positive / truth 2/2 tested / recall 1.0 / precision null
- AC20 strict profile-less v15（回归）：
  - 11 records / 7 positive / truth 7/11 tested / recall 0.6364 / precision null
- 全量测试：**717 passed / 4 skipped**
- 6 case 最近一次完整回归仍是 Round 10 的 **21/22**；本轮未重跑 case_runner。

## DIR-825 的通用修复

### 1. `cmdi` 命令类别别名

静态分析把 `sub_413C60` 的 `system` 链标成 `sink_category="cmdi"`，但动态侧此前
只识别 `ci`/`cmd`：

- `can_exec` 为 false，不使用 marker；
- `payloads("cmdi")` 落到默认 512B / `;id;` 数据载荷。

现在 `poc_build.is_command_category()` 统一识别 `ci`、`cmd`、`cmdi`，并用于：

- `poc_build.payloads()` 与 form/multipart/query 请求生成；
- `dynamic_runner.run_queue()` 的 `can_exec`；
- `endpoint_discovery` 的命令探针；
- `dynamic_poc_assist` 的 probe_command。

因此 `sub_413C60` 真正进入 shell 注入载荷 + marker 检查，而不是“数据 payload
没崩 = no positive”。

### 2. 静态表单 companion fields

方向 2026-12-28 v7 时 `sub_413C60` 已使用 shell 载荷但仍无 marker，因为自动请求
只发送 tainted 参数，缺失表单路由字段。新增：

- `page_endpoint_analysis.scan_forms()`：从静态页面表单提取字段和**非敏感、
  非模板、静态默认值**的 hidden fields；
- `dynamic_runner` 按 endpoint + tainted 参数匹配表单；
- `poc_build.build_requests(..., companion_fields=...)` 把 companions 合并进
  form body / query body，并记录 `req.companion_fields`。

DIR-825 的 `www/do_wps.asp` 提供了：

`html_response_page=do_wps_save.asp`、
`html_response_return_page=do_wps.asp`、`reboot_type=none`。

最终 `sub_413C60` 的确认行：

- `sink_category=cmdi`
- `wps_sta_enrollee_pin = x'$(echo x>m13628fc6a9)'`
- companions：`html_response_page`、`html_response_return_page`、`reboot_type`
- `status=exec-confirmed`，marker 内容 `x\n`

### 3. 按 rootfs 选择 marker 命令

M32 有 `bin/touch`；DIR-825 的 busybox rootfs **没有 touch**。受控 A/B 在同一个
M32 accepted 服务上得到：

| 条件 | loopback `127.0.0.1` | host `192.168.123.254` |
|---|---|---|
| `touch marker` | exec-confirmed | exec-confirmed |
| `echo x>marker` | no-crash | no-crash |

所以 host 不是原因；echo 中的 `>` 与 M32 的 multipart filename handler 不兼容。
现在 `_dynamic_marker_command()`：

- rootfs 存在 `bin/touch` / `usr/bin/touch` / `sbin/touch` / `usr/sbin/touch`
  → 用 `touch marker`；
- 否则使用 shell 内建 `echo x>marker`。

这把 M32 v16 从 v15 的 1/2 恢复到 2/2，同时保留 DIR-825 无 touch 环境的命中。
证据：`docs/evidence/2026-12-28-m32-marker-ab/`。

### 4. 模型无改动时的确定性 fallback

连续观察到的模型波动（见“负证据”）：模型有时返回与上一版相同的 adapter，
导致 duplicate_adapter 停止。现在 AutoRepairLoop 在模型 repair 无变化时：

- 若有 probe `missing_critical_steps`：
  - 在最后一个 `start_process` 主 action 前插入结构步骤（write_text /dev、
    依赖 start_process、wait_path、ensure_dummy_interface、patch_file）；
  - 把 `wait_port` 放到主 action 之后；
  - 记录 `probe_fallback`；
- 若失败是 `acceptance_failed` 且上一个 HTTP 响应含 JS 登录跳转目标：
  - 自动追加对该目标路径的 GET；
  - 记录 `redirect_fallback`。

fallback 只改变候选 adapter，最终仍必须通过 acceptance gate、dynamic verdict
和 truth 评测。M32 v15 的 trace 实际显示：模型 no change → 自动应用 7 个
critical steps → 后续 accepted。redirect fallback 在 v10 未被触发（模型自己修好了
acceptance），由单测覆盖；v9 的负运行说明该场景真实存在。

## 剩余漏报

- `sub_413868`：串口链要求 `wps_pin` 恰好 8B；当前自动命令载荷仍是 17–23B。
  需要“长度受限参数”的短 payload/marker 策略。
- `set_basic_api`：仍是 `dynamic_unverified / no-listener`。前一个
  `sub_414134` crash 后 httpd 死亡，runner 没有在 report 之间重启服务；另外
  report queue 是 `/goform/set_basic_api` + `input`，历史 live proof 是
  `/apply.cgi` + `countdown_time`/`hostname`。
- AC20 的 login 是 JS 驱动（`login.html` 的 form 无 action/name，
  `js/login.js` 用 AJAX `/login/Auth` + `hex_md5`），当前静态 `<form>` 提取为空。
  AC20 v12/v14 出现模型编造空 `POST /login.html`、随后 repair no-op 的负运行；
  AC20 v15 用同一最终代码成功 11/7。下一轮应提取 JS 登录 endpoint/哈希并拒绝
  空 POST 登录验证。

## 负证据与模型波动

- DIR-825 v9：模型把登录后请求写成 `GET /`，acceptance 看到 LOGIN 页；模型
  no-op 后 duplicate，未到 dynamic。该负运行促成 redirect fallback。
- M32 v13：模型 repair no-op；促成 structural probe fallback。
- M32 v15：fallback 后 accepted，但 echo marker 在 M32 仅命中 `sub_417280`；
  促成 rootfs-aware touch/echo 选择，v16 恢复 2/2。
- AC20 v12、v14：模型 repair 失败（空 POST /login.html 或无效登录路径），
  均未到 dynamic；AC20 v15 同一最终代码成功 11/7。
- 这些负运行均按“未验证/失败”记录，不转成 recall 或安全结论。

## 证据

- DIR-825 v10：
  - `docs/evidence/2026-12-28-dir825-strictblind-v10/`
  - `docs/evidence/2026-12-28-dir825-strictblind-v10/remote-dynamic/`
  - validator/truth：`m4-evidence-validator/dir825-v10-{validate,truth}.json`
- DIR-825 v9 负运行：
  - `docs/evidence/2026-12-28-dir825-strictblind-v9-negative/`
- M32 v16：
  - `docs/evidence/2026-12-28-m32-strictblind-v16/`
  - `docs/evidence/2026-12-28-m32-strictblind-v16/remote-dynamic/`
- M32 marker A/B、v15 与 v13 负运行：
  - `docs/evidence/2026-12-28-m32-marker-ab/`
  - `docs/evidence/2026-12-28-m32-strictblind-v15-negative/`
  - `docs/evidence/2026-12-28-m32-strictblind-v13-negative/`
- AC20 v15 及负运行：
  - `docs/evidence/2026-12-28-ac20-strictblind-clean-v15/`
  - `docs/evidence/2026-12-28-ac20-strictblind-clean-v14-negative/`
  - `docs/evidence/2026-12-28-ac20-strictblind-clean-v12-negative/`

## 边界

- DIR-825 只报 4 个 report-backed truth：`tested=4`，不是覆盖全部 NVD 条目。
- 无负例 truth，`precision=null`，不是 1.0。
- `dynamic_unverified` / failure / no-op repair 都不计 positive，也不称为“安全”。
