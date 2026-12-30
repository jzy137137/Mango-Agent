# AC15 逐 chain 服务重启修复与动态 A/B 验证（Round 22）

日期：2026-12-30。Round 21 的完整 AC15 local pipeline 发现：逐 report 服务
重启已生效，但同一 report 内某个 chain 崩溃后，后续 chain 仍会落到已死亡的
服务上。本轮修复这一缺口，并用同一个 accepted adapter 做动态 A/B 对照。

## 问题

Round 21 结果：

- 32 records / 12 positive；
- 12 次 report 边界重启全部 executed；
- 224 条请求行中 219 条 identity verified，5 条 false；
- 5 条 false 中有 4 条 no-listener、1 条 env-broken，全部出现在同一 report
  前面某个 chain 已崩溃之后的后续 chain；
- 链级 verdict：12 crash、7 unverified、35 no-crash、0 confirmed。

根因是 `dynamic_runner.run_queue` 在一次 `run_queue` 调用中复用同一个
`ServiceSession` 跑该 report 的所有 selected chains，而 report 边界重启发生在
`run_queue` 之外；因此 report 内后续 chain 没有重启入口。

## 修复

### `mango/dynamic/dynamic_runner.py`

- `run_queue(..., chain_restart=None)` 新增可选回调；
- 在进入某个 chain 前，如果：
  - `external_service=True`；
  - 当前 `env_broken` 为 false；
  - 共享 external session 存在；
  - 回调存在；
  - 上一 chain 有 crash 行，或当前端口不可达；
  
  则调用 `chain_restart(before_chain_index=..., function=...)`；
- 新增 `_restart_external_session()`：
  - 调用回调；
  - 停止旧 external session/monitor；
  - 用原 session 参数重建 `ServiceSession` 并 `start()`；
  - 如果重建失败，保留旧 session 继续如实返回 `no-listener`，不退回本地
    启动服务，避免把“服务已死”伪装成本地请求结果；
- 每个 chain 后记录 `previous_chain_crashed`；
- 新增 `result["chain_service_restarts"]` 记录 chain 边界重启。

### `mango/dynamic/new_firmware_runner.py`

- 新增 `_chain_restart_callback()`：
  - 调用既有 `_restart_accepted_service()`；
  - 调用 `_service_identity_for()` 重新采集真实 listener identity；
  - 记录 `scope="chain"`、`before_folder`、`before_chain_index`、`function`；
  - 追加到统一的 `service_restarts` 列表；
- 接入全部三个 dynamic 入口：
  - `run_new_firmware`；
  - `run_new_firmware_with_repair`；
  - `run_new_firmware_live`；
- 既有 report 边界重启记录补充 `scope="report"`，便于审计区分；
- 在 legacy `run_new_firmware` 中也补上 report 边界重启，避免该入口保留旧的
  服务生命周期缺陷。

## 单元测试

- 新增 `tests/test_dynamic.py` 的 external chain 测试：
  - 第一个 chain 返回 crash 时，第二个 chain 前必须调用 `chain_restart`；
  - 回调后创建新的 session，旧 session 被停止；
  - 新 session 只收到第二个 chain 的请求；
  - chain verdict 分别为 `dynamic_crash` / `dynamic_no_crash`；
  - 没有 crash 时不调用回调，不创建第二个 session；
- 新增 `tests/test_new_firmware_runner.py` 的 wiring 测试：
  - live runner 的 `dynamic_kwargs` 带 callable `chain_restart`；
  - 调用后 `service_restarts` 记录 scope=chain、folder、chain_index、
    function、status 与 identity；
- Windows 全量：`Ran 870 tests / OK (skipped=8)`；
- VM POSIX 定向（同一组 14 个模块）：`Ran 179 tests / OK`；
- VM runner 专项：`Ran 26 tests / OK`；
- VM 上 `tests.test_dynamic` 因缺 `agent.py` 无法 import，因此 dynamic_runner
  回调的两个新单测由 Windows 全量覆盖；VM 侧由下面的真实 A/B 覆盖运行路径。

## 真实 A/B 验证

输入使用 Round 21 已 accepted 的同一 adapter、同一干净 rootfs 副本和同一批
32 个 AC15 reports；运行前删除旧动态产物。直接调用
`run_new_firmware_with_repair(..., max_rounds=1)`，不调用 LLM。

配置与 Round 21 一致：support profile/runtime profile/auto hints/coverage/
init runtime probe/firmagent assist 关闭，service identity record 开启、
gate 关闭，依赖 NVRAM shim 和 NVRAM 数据，仍为 **runtime-assisted**，不是
strict profile-less。

### 结果

```text
stage = dynamic_done
records = 32
positive_count = 12
service_restart_count = 19
  report scope = 12
  chain scope  = 7
elapsed_s = 1423.6
```

12 个 positive 与 Round 21 完全相同：

```text
formSetSpeedWan
setSmartPowerManagement
GetParentControlInfo
saveParentControlInfo
fromDhcpListClient
formSetPPTPUserList
fromAdvSetLanip
formSetVirtualSer
fromSetRouteStatic
addWifiMacFilter
formWifiWpsOOB
formExpandDlnaFile
```

19 次重启全部：

```text
status = executed
ok = true
service_identity.verified = true
```

7 次 chain 边界重启均发生在某个 report 内前面的 chain 已 crash 后：

```text
C0067-a0 chain 2  setSmartPowerManagement
C0120-a0 chain 1  GetParentControlInfo
C0222-a0 chain 2  formSetVirtualSer
C0229-a0 chain 2  fromSetRouteStatic
C0266-a0 chain 2  addWifiMacFilter
C0274-a0 chain 3  formWifiWpsOOB
C0295-a0 chain 5  formExpandDlnaFile
```

### A/B 对比

同一个 accepted adapter（JSON 内容完全一致；规范 SHA-256
`fb7a72f3c479df8856949cd1f7c999c669bcfcc7a4f3e90c17256a3d53a03bc4`）：

| 指标 | Round 21（report 边界） | Round 22（report + chain 边界） |
|---|---:|---:|
| records / positive | 32 / 12 | 32 / 12 |
| 请求行 | 224 | 238 |
| crash 行 | 12 | 18 |
| no-crash 行 | 205 | 220 |
| no-listener 行 | 4 | 0 |
| env-broken 行 | 3 | 0 |
| 有 identity 收据 | 224 | 238 |
| identity verified=true | 219 | 238 |
| identity verified=false | 5 | 0 |
| chain dynamic_crash | 12 | 18 |
| chain dynamic_unverified | 7 | 0 |
| chain dynamic_no_crash | 35 | 36 |
| chain dynamic_confirmed | 0 | 0 |
| service_restarts | 12（report） | 19（12 report + 7 chain） |

结论：

- 5 条 identity false 全部消失，238/238 请求的 identity 均为 verified；
- 7 条此前被已死服务遮蔽的 chain 现在真正执行：6 条变成 crash、1 条变成
  no-crash；no-listener 和 env-broken 均为 0；
- positive record 数仍为 12，说明本轮修复没有通过放宽判定制造新 positive；
  额外 6 条 crash 发生在已经 positive 的 report 内，属于被恢复出来的证据；
- A/B 的差异可由逐 chain 重启直接解释：同一 adapter、同一 reports，仅运行
  代码生命周期逻辑不同。

动态运行总耗时 1423.6s；Round 21 的总耗时 1380.6s 包含 discovery/repair，
两者耗时不能直接作为性能对比。

## truth 上下文

仍使用 `data/truth-ac15.json` 作上下文对照，不是 strict benchmark：

```text
truth_total = 35
truth_tested = 32
found = 12
missed = 20
untested = 3
recall on tested = 0.375
positive functions not in truth = []
precision = null
```

## 清理与标签

- VM 的 rootfs、reports、输出、临时 adapter/staged、脚本、日志、归档均已
  删除；qemu/cfmd/httpd 无残留；run 目录 mount 已卸载；源 rootfs `/bin/httpd`
  哈希未变；
- A/B 之后仅在 legacy `run_new_firmware` 的 `finally` 中补充了
  `_cleanup_repaired_service` 清理调用；该入口未参与 A/B 的 with-repair
  运行路径，改动后 Windows 870/OK 与 VM 定向 179/OK 已重跑；
- 仍是 **runtime-assisted**，不是 strict profile-less；
- 本轮是动态 A/B，不是从 discovery 重新调 LLM 的完整 pipeline；下一轮仍需
  用最终代码完整重跑 AC15 local pipeline；
- 最终 strict 新固件只读验收仍待完成；
- 6 case 最近真实结果仍是 Round 12 的 21/22。

## 证据

- `docs/evidence/2026-12-30-ac15-chain-restart-fix/summary.json`
- `docs/evidence/2026-12-30-ac15-chain-restart-fix/result.json`
- `docs/evidence/2026-12-30-ac15-chain-restart-fix/run.log`
- `docs/evidence/2026-12-30-ac15-chain-restart-fix/receipts.json`
- `docs/evidence/2026-12-30-ac15-chain-restart-fix/rows.json`
- `docs/evidence/2026-12-30-ac15-chain-restart-fix/ab-comparison.json`
- `docs/evidence/2026-12-30-ac15-chain-restart-fix/truth-comparison.json`
- `docs/evidence/2026-12-30-ac15-chain-restart-fix/ac15_chain_restart_fix_test.py`
- `docs/evidence/2026-12-30-ac15-chain-restart-fix/windows-full-test.log`
- `docs/evidence/2026-12-30-ac15-chain-restart-fix/windows-targeted-tests.log`
- `docs/evidence/2026-12-30-ac15-chain-restart-fix/vm-targeted-tests.log`
- `docs/evidence/2026-12-30-ac15-chain-restart-fix/vm-runner-tests.log`
- `docs/evidence/2026-12-30-ac15-chain-restart-fix/reports.tar.gz`（本地归档，
  `.gitignore` 忽略）
