# M32 `sub_419930` 找回：相对 marker + rootfs 搜索（Round 14）

> **Round 16 update**：相对 marker 策略保留，但 marker 命令改为 rootfs-aware：
> 有 `touch` 用 `touch`，无 `touch`（如 DIR-825 busybox）才用 shell 内建
> `echo x>marker`。受控 A/B 显示 M32 上 echo 的 `>` 不兼容 filename handler；
> M32 v16 用 touch 恢复 2/2，v15 的 echo 运行保留为 1/2 负证据。

日期：2026-12-28。

## 结论

- M32 strict profile-less v10：**accepted → dynamic_done，2 records / 2 positive**
- `sub_417280`、`sub_419930` 均为 `dynamic_confirmed`
- metadata：`profile_assisted=false / support_profile_used=false /
  runtime_profiles_used=0 / auto_hints_used=false / hints=0`
- M4 validator：`ok=true / blind_evidence=true`
- 离线 truth（`data/truth-m32.json`）：
  `tested_truth=2 / tp=2 / fn=0 / recall=1.0 / precision=null`
  （无负例 truth；scenario-only `sub_423160` 仍不在 report 队列）

注意：v10 的 clean rootfs 恢复了固件 `/tmp/www3` 静态 Web 根目录（见下文）。
这不是 profile/hint，但它是测试夹具修正；v9 的 clean tar 漏掉了该目录。

## 为什么 v8/v9 漏掉 `sub_419930`

Round 13 的 M32 v8 只有 `sub_417280` 命中，`sub_419930` 仍是
`dynamic_no_crash`。Round 14 先验证了“payload 长度”假设：

- v9 用 15 字符绝对 marker `/tmp/m<9hex>`，确实把 command-injection
  `value_len` 降回旧基线的 44B；
- `sub_419930` 仍然 202/500、无 marker，truth 仍是 1/2 tested；
- 所以**长度不是充分解释**。v9 是有效负结果，归档在
  `docs/evidence/2026-12-28-m32-strictblind-v9-negative/`。

v9 的 clean rootfs 还缺少固件 `/tmp/www3`。原始 M32 rootfs 的该目录包含
HTML/JS 静态网页，而 clean tar 只有 `tmp/` 空目录。恢复 Web 根后，用相同
host `192.168.123.254`、accepted DHMAPI pre-request 和绝对 marker 复测，
`sub_419930` 仍不命中，说明 Web 根不是唯一原因。

## 受控 marker 矩阵

在同一个已启动的 accepted 服务上，用 `auto_loop` 对 `sub_419930` 做受控实验：

| 条件 | host | 登录 pre-request | 注入命令 | check | 结果 |
|---|---|---|---|---|---|
| hostip_auth | 192.168.123.254 | 有 | 绝对 marker | rootfs 绝对路径 | no-crash |
| hostip_noauth | 192.168.123.254 | 无 | 绝对 marker | rootfs 绝对路径 | no-crash |
| loop_auth | 127.0.0.1 | 有 | 绝对 marker | rootfs 绝对路径 | no-crash |
| loop_noauth | 127.0.0.1 | 无 | 绝对 marker | rootfs 绝对路径 | no-crash |
| loop_oldcmd | 127.0.0.1 | 无 | `touch dlink_dyn_proof` | `/tmp/www3/dlink_dyn_proof` | **exec-confirmed** |
| hostip_auth_rel | 192.168.123.254 | 有 | `touch m32rel00001` | `/tmp/www3/m32rel00001` | **exec-confirmed** |
| hostip_noauth_rel | 192.168.123.254 | 无 | `touch m32rel00002` | `/tmp/www3/m32rel00002` | **exec-confirmed** |
| loop_noauth_rel | 127.0.0.1 | 无 | `touch m32rel00003` | `/tmp/www3/m32rel00003` | **exec-confirmed** |

结论：

- host 与登录 pre-request 在这一组实验中没有改变结果；
- 带 `/` 的绝对 marker 命令在这个 handler 下没有产生 marker；
- **不含路径分隔符的相对 marker 命令可以执行**，并且可以在 `/tmp/www3`
  找到副作用文件；
- 这与“上传 handler 的 filename 清洗/校验拒绝带路径的 filename”一致，
  但本轮修复不依赖该内部解释，而是直接改为可验证的相对 marker 策略。

原始 dynamic 结果归档在
`docs/evidence/2026-12-28-m32-marker-matrix/marker-matrix/`。

## 通用修复

没有按固件名增加 `sub_419930`/`/tmp/www3` 特判。

1. `new_firmware_runner._dynamic_marker(function)` 改为
   `m` + sha1(function)[:10]：11 字符、无 `/`、每个函数唯一。
2. 三个 new-firmware runner 的 `dynamic_kwargs` 都加入
   `check_search=True`，`cmd="touch <marker>"`、`check=<marker>`。
3. `dynamic_runner.run_queue(..., check_search=True)`：
   - 要求 `check` 是 bare filename 且提供 rootfs；
   - 每条请求前删除 rootfs 中所有同名 marker，避免旧文件误报；
   - 请求后在 rootfs 下搜索该 marker，跳过 `proc`/`sys` 和 symlink 目录；
   - 找到后仍走原来的 `exec-confirmed` + `_read_effect`；
   - `measurements["check_search"]` 记录该策略，便于 validator/审计。
4. 默认 `check_search=False`，原有显式 `check` 路径与 recipe marker 语义不变；
   只有 new-firmware pipeline 启用 rootfs 搜索。

## 证据与验证

- M32 v10：
  - `docs/evidence/2026-12-28-m32-strictblind-v10/`
  - `docs/evidence/2026-12-28-m32-marker-matrix/m32-v10-dynamic/`
  - `docs/evidence/2026-12-28-m4-evidence-validator/m32-v10-validate.json`
  - `docs/evidence/2026-12-28-m4-evidence-validator/m32-v10-truth.json`
  - stage=`dynamic_done`，2 records / 2 positive，elapsed 18.7s
  - attempts：第 1 轮 `start_httpd_service` 失败，probe adoption 补齐
    csmanuds/mtd3/br0/mode patch/wait_port 后第 2 轮 accepted
- M32 clean rootfs：
  - httpd SHA256 `da9265da6dcc9f50b76d0a6d9ba578f260427c3f162cbd1abadf354a8a467bd8`
  - 从 tar 重建 modes/symlinks/dev，并恢复固件 `/tmp/www3`；
  - 删除 `dlink_dyn_proof`、`probe.html` 等运行产物；
  - clean 与 original 的静态 Web 文件 SHA256 清单均为 1139 个文件，diff 为空：
    `docs/evidence/2026-12-28-m32-marker-matrix/webroot/`。
- AC20 回归 v10（同一 marker 策略）：
  - `docs/evidence/2026-12-28-ac20-strictblind-clean-v10/`
  - stage=`dynamic_done`，11 records / 7 positive，elapsed 121.5s
  - metadata 全 blind；validator `ok=true / blind_evidence=true`
  - truth：`tested_truth=11 / tp=7 / recall=0.6364 / precision=null`
  - 归档：`ac20-v10-validate.json`、`ac20-v10-truth.json`
- 全量测试：**701 passed / 4 skipped**
- 6 case 最近一次完整回归仍是 Round 10 的 **21/22**；本轮 `check_search`
  默认关闭，case_runner 路径没有启用该选项。

## 结论边界

- `sub_423160` 仍是 scenario-only，不在 report 队列，因此 M32 truth 只报
  tested 2/2，不把 3 个正例 truth 说成 3/3。
- 没有负例 truth，`precision=null`，不是 1.0。
- `dynamic_confirmed` 表示对应动态 payload 的 marker 副作用已确认；不把
  `no-crash` 当“安全”。
