# DIR-825 strict profile-less：proc 挂载与登录表单线索（Round 15）

> **Round 16 update**：加入 `cmdi` 类别统一、静态表单 companion fields、
> rootfs-aware marker 命令和 repair fallback 后，DIR-825 v10 truth 已提升到
> tested 4 / tp 2 / recall 0.5。本文保留 Round 15 v5 的 proc/login 证据；
> 新结果见 [DIR-825 truth 2/4](2026-12-28-DIR825-Truth-Recall-2of4-And-Repair-Fallbacks.md)。

日期：2026-12-28。

## 结果

- DIR-825 strict profile-less v5：**accepted → dynamic_done，4 records / 1 positive**
- flags：`--no-support-profile --no-runtime-profiles --no-auto-hints`
- metadata：`profile_assisted=false / support_profile_used=false /
  runtime_profiles_used=0 / auto_hints_used=false / hints=0`
- M4 validator：`ok=true / blind_evidence=true`
- 离线 truth（`data/truth-dir825.json`）：
  `tested_truth=4 / tp=1 / fn=3 / recall=0.25 / precision=null`
  （无负例 truth）
- 命中：`sub_414134`（`/ntp_sync.cgi` / `ntp_server`）→ `dynamic_crash`
- 漏报：`sub_413868`、`sub_413C60`、`set_basic_api`

这是 DIR-825 在严格 profile-less 下第一次 valid accepted→dynamic；truth
recall 从历史 0/4 提升到 1/4，不把它包装成 4/4。

## 根因：AdapterExecutor 启动服务前没有挂载 `/proc`

历史 `dir825_scenarios` 用 qemu `/proc/<pid>/mem` 把空的 17 字节客户端键
补成 `00:11:22:33:44:55`。Round 15 的受控实验表明不需要这个固件内存补丁：

- 服务启动时 rootfs 的 `/proc` 未挂载；
- 未挂载时，登录 POST 虽然返回跳转 `index.asp`，但 `con_info` 的客户端键
  始终全零；下一条 `GET /index.asp` 返回 7336B 的 LOGIN 页；
- 即使往 dummy 接口添加一个带 MAC 的 ARP 邻居，未挂载 proc 时键仍全零；
- **挂载 proc 后**，`httpd` 的 IPv4 accept 路径可以读取客户端信息并生成键：
  - loopback 源 → `00:00:7f:00:00:01`
  - br0 源 `192.168.0.2` → 邻居 MAC `00:11:22:33:44:55`
  - enp0s3 源 `192.168.56.101` → `00:00:c0:a8:38:65`
- 挂载 proc 后，base64 admin/空口令登录的下一条 `GET /index.asp` 返回
  5482B，title 为 `D-LINK CORPORATION, INC | WIRELESS ROUTER | HOME`，不再是
  LOGIN 页。

因此缺失 `/proc` 是会话不持久化的通用 rehost 环境问题；客户端键算法本身
不是固件专属漏洞。

## 通用修复

### 1. AdapterExecutor 在服务启动前挂载 proc/sys

- `runtime_env._mount_capable()` 只在 Linux root 且存在 mount 时启用；
- `AdapterExecutor.main` 在创建 snapshot 之后、执行 adapter 之前调用
  `runtime_env.ensure_proc_mounts(rootfs)`；
- 失败/异常回滚前调用 `runtime_env.release_proc_mounts(rootfs)`，使用
  `umount -l`，避免回滚时根目录被挂载点占住；
- 成功时保留挂载给 live service；`new_firmware_runner` 结束时仍按原逻辑清理
  rootfs 挂载。

这使“需要在启动/接受请求时读取 `/proc`/ARP 的服务”在所有 adapter attempt 的
第一次启动就获得正确环境，而不是等到 dynamic 阶段才挂载。

### 2. staged briefing 提供登录表单与 JS 编码线索

`discovery_agent.extract_login_form_hints` 从登录页面静态提取：

- form action、method；
- 字段名、type、hidden fields；
- `encode_base64`/`btoa`/`encode64` 赋值语句涉及的 `base64_fields`；
- 对应的 JS evidence 行。

该结果进入 `build_rootfs_briefing` 的 `login_form_hints`，并经
`staged_discovery` 白名单传递到 AdapterComposer 与 repair prompt。同时补回
`nvram_network_lines` 的 staged 传递。

DIR-825 v5 的 staged 中实际得到：

- `action=login.cgi`、`method=POST`；
- hidden fields 包含 `login_name`、`login_pass`、`graph_id`；
- `base64_fields=["graph_code","graph_id","login_name","login_pass"]`；
- `encoding_evidence` 包含 `get_by_id("login_name").value=encode_base64(...)`。

模型据此生成了：

- `login_name=YWRtaW4=`（base64 admin）、`login_pass=`（空口令）；
- `POST /login.cgi` 后增加 `GET /index.asp`；
- 从 `nvram_network_lines` 得到 `lan_ipaddr=192.168.0.1`，创建
  `br0 192.168.0.1/24` 并等待该 host 的 80 端口。

accepted adapter 的 acceptance 是 `http_last_status=200` +
`http_last_body_not_contains "login.cgi"`。`repair.json` 中 accepted history 的
最后一次 HTTP 是 `GET /index.asp`，返回 5482B、title HOME；因此本次
accepted 是实际认证后的页面，不是 login 200 假接受。

## 动态阶段与剩余漏报

dynamic pre-request 复用了 accepted 的 `POST /login.cgi`：

- login pre-request 返回跳转 `http://192.168.0.1/index.asp`（320B）；
- trigger 请求返回跳转 `http://192.168.0.1/`（311B），不是登录失败页；
- 4 个 report 的 `measurements` 都记录了 `check_search=true` 和登录
  pre-request。

剩余 3 个 truth 漏报是不同问题：

1. **`sub_413868`**：动态行使用 23/22/22/21/17/19/23B 与 64..2048B payload；
   历史 live proof 要求 `wps_pin` 恰好 8B（`';ls>x #`）。自动 payload 集没有
   覆盖 8B 长度约束。
2. **`sub_413C60`**：动态行只发送 tainted 参数
   `wps_sta_enrollee_pin`（512/4B）或 `html_response_page`（64..2048B）；
   历史 live proof 的 POST form 同时带 `html_response_page=index.asp` 和
   `wps_sta_enrollee_pin=0';echo PWNED > /tmp/...;#`。自动请求缺少 companion
   字段，输出均 redirect 到 `/`，没有 marker。
3. **`set_basic_api`**：`control.status=no-listener`，两条链均
   `dynamic_unverified`。原因是前一个 `sub_414134` report 触发 SIGSEGV 后
   httpd 已死亡，runner 没有在 report 之间重启 accepted 服务。另有 endpoint/
   field 映射差异：report 队列是 `/goform/set_basic_api` + `input`，历史 live
   proof 是 `/apply.cgi` + `countdown_time`/`hostname`。

这些是 Round 16 的通用改进方向（payload 长度覆盖、companion fields、report
间服务重启/隔离），不是“固件没有漏洞”。

## 回归与验证

- full suite：**706 passed / 4 skipped**
- AC20 strict-blind v11：
  - 11 records / 7 positive / 122.7s
  - metadata 全 blind；validator `ok=true / blind_evidence=true`
  - truth：`tested_truth=11 / tp=7 / recall=0.6364 / precision=null`
- M32 strict-blind v11：
  - 2 records / 2 positive / 18.9s
  - metadata 全 blind；validator `ok=true / blind_evidence=true`
  - truth：`tested_truth=2 / tp=2 / recall=1.0 / precision=null`
- 6 case 最近一次完整回归仍是 Round 10 的 **21/22**；本轮改动不在
  case_runner 路径，没有重跑 6 case。

## 证据

- DIR-825 v5：
  - `docs/evidence/2026-12-28-dir825-strictblind-v5/`
  - `docs/evidence/2026-12-28-dir825-strictblind-v5/remote-dynamic/`
  - `docs/evidence/2026-12-28-dir825-strictblind-v5/experiments/`
  - `docs/evidence/2026-12-28-m4-evidence-validator/dir825-v5-validate.json`
  - `docs/evidence/2026-12-28-m4-evidence-validator/dir825-v5-truth.json`
- AC20 v11：
  - `docs/evidence/2026-12-28-ac20-strictblind-clean-v11/`
  - `docs/evidence/2026-12-28-m4-evidence-validator/ac20-v11-validate.json`
  - `docs/evidence/2026-12-28-m4-evidence-validator/ac20-v11-truth.json`
- M32 v11：
  - `docs/evidence/2026-12-28-m32-strictblind-v11/`
  - `docs/evidence/2026-12-28-m4-evidence-validator/m32-v11-validate.json`
  - `docs/evidence/2026-12-28-m4-evidence-validator/m32-v11-truth.json`

## 边界

- DIR-825 只测试 4 个 report-backed truth；`tested_truth=4`，不把
  `truth_untested` 或未发现的 CVE 说成已覆盖。
- 无负例 truth，`precision=null`，不是 1.0。
- `dynamic_unverified` 仍按未验证处理，不计 positive，也不当“安全”。
