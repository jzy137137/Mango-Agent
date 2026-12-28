# report 间服务重启与 AC20 replay（Round 18）

日期：2026-12-28。

## 结果

本轮新增了 report 之间的服务可达性检查和 accepted service 自动重启。为
隔离验证这一动态阶段改动，用上一轮 strict profile-less 产出的 accepted
adapter 在 clean rootfs 上做 **非盲 replay**：

- DIR-825 v11 accepted-adapter replay：
  - 4 records / 3 positive
  - `service_restarts=[{"before_folder":"41b6b0","status":"executed",
    "ok":true,"steps":2,"elapsed_s":1.5}]`
  - `set_basic_api` 从旧结果的 `dynamic_unverified / no-listener` 变为
    **`dynamic_no_crash`（2 条链）**
  - truth：`tested_truth=4 / tp=3 / fn=1 / recall=0.75 / precision=null`
- AC20 v15 accepted-adapter replay：
  - **11 records / 8 positive**
  - 8 个 report 触发服务重启，全部 `status=executed`：
    `C0002 / C0007 / C0008 / C0009 / C0010 / C0011 / C0012 / C0013`
  - truth：`tested_truth=11 / tp=8 / fn=3 / recall=0.7273 / precision=null`
  - 新增命中：`setSchedWifi`（dynamic_crash）；仍缺
    `form_fast_setting_wifi_set`、`formsetpptpserver`、`saveparentcontrolinfo`
- 全量测试：**723 passed / 4 skipped**
- 6 case 最近一次完整回归仍是 Round 10 的 **21/22**；本轮未重跑 case_runner。

注意：这两个 replay 使用已接受的 adapter，**不是新的 strict blind 发现**。
它们的 `evidence_validator validate` 返回 `ok=true`，但带有
`pipeline metadata is missing; assisted/blind status cannot be verified`
warning；因此不能把 replay 宣称为 blind evidence。strict blind 仍以完整的
pipeline run 为准：DIR-825 v11 3/4、M32 v17 2/2、AC20 v15 7/11。

## 通用修复

`new_firmware_runner` 在 live dynamic 的 report 循环中：

1. 除第一个 report 外，进入下一个 report 前检查
   `_service_reachable(host, port)`；
2. 若不可达，调用 `_restart_accepted_service`；
3. `_restart_safe_adapter` 选择主启动 action：
   - 优先包含目标端口 `wait_port` 的 start_process action；
   - 否则选择最后一个 start_process action；
   - 只保留 `start_process`、`wait_port`、`wait_path`、
     `ensure_dummy_interface`，不重新执行文件写入/补丁/HTTP 请求；
4. 通过 `AdapterExecutor` 执行过滤后的 restart adapter，不创建 snapshot；
5. 在结果顶层记录 `service_restarts`（before_folder、ok、status、
   failed_action、steps、elapsed_s）。

仍然由 acceptance、dynamic verdict 和 truth 作为最终门禁；重启失败时不会
把 no-listener 变成 no-crash 或 positive。

## AC20 的变化

旧 AC20 严格 profile-less v15 结果为 7/11。此前的 report crash 后服务死亡，
后续 report 会变得不可用。replay 在 8 处自动重启 httpd 后：

- 每个被重启的 report 都拿到了真实 control 和请求结果；
- `setSchedWifi` 新增为 `dynamic_crash`；
- 7 positive 提升为 8 positive，truth recall 从 7/11 → 8/11。

这验证了“一次 crash 不应污染后续 report”的通用修复方向。但 replay 使用
accepted adapter，不证明当前代码下 AC20 的完整 strict blind pipeline 已稳定
复现：AC20 v16 在 repair 阶段因模型生成空 `POST /login.html` 后 no-op
失败。下一轮仍需处理 JS 驱动登录（`/login/Auth` + `hex_md5`）和无效登录
请求的确定性校验。

## 剩余 `set_basic_api`

重启后 `set_basic_api` 不再是 `dynamic_unverified`，但它仍缺 4/4 的 truth
命中：

- report 中 `endpoints=[]`、`source_param=""`；
- 当前动态阶段只能猜 `/goform/set_basic_api` + `input`；
- 历史 live proof 是 `/apply.cgi` + `countdown_time` / `hostname`；
- 需要解析 callback/ui_to_nvram 表或从页面表单建立 endpoint→field 映射。

这是一项独立于 report 隔离的 endpoint mapping 问题，不能把“真实请求后
no-crash”当成安全或 positive。

## 验证

- full suite：**723 passed / 4 skipped**
- replay `validate`：`ok=true`，但警告 pipeline metadata 缺失，不能作为 blind
  evidence；replay `truth`：DIR-825 3/4、AC20 8/11
- strict profile-less 当前完整结果：DIR-825 v11 3/4、M32 v17 2/2、
  AC20 v15 7/11

## 证据

- DIR-825 replay：
  - `docs/evidence/2026-12-28-dir825-v11-replay-restart/`
  - `docs/evidence/2026-12-28-m4-evidence-validator/dir825-v11-replay-{validate,truth}.json`
- AC20 replay：
  - `docs/evidence/2026-12-28-ac20-v15-replay-restart/`
  - `docs/evidence/2026-12-28-m4-evidence-validator/ac20-v15-replay-{validate,truth}.json`
- 现有 strict profile-less：
  - `docs/evidence/2026-12-28-dir825-strictblind-v11/`
  - `docs/evidence/2026-12-28-m32-strictblind-v17/`
  - `docs/evidence/2026-12-28-ac20-strictblind-clean-v15/`

## 边界

- replay 的 accepted adapter 复用已有 strict profile-less 产物，但不是新的
  无 profile 发现运行。
- 无负例 truth，`precision=null`。
- `set_basic_api` 仍漏报；`dynamic_no_crash` 不是安全结论。
