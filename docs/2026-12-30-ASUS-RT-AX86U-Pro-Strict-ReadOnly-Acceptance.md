# ASUS RT-AX86U Pro：strict profile-less 只读验收（动态阶段）

日期：2026-12-30。目标是一台不在 6 case 回归中的新固件：ASUS RT-AX86U Pro。
本轮取得 **dynamic_done / 1 record / 1 positive / dynamic_crash=1**，并在
`service_identity_gate=true` 下收到 control 与 crash 请求各 1 条
`service_identity.verified=true` 收据。

**口径必须同时看下面两条：**

- 动态验收在 strict profile-less 配置下完成：无 support profile、无 runtime
  profile、无 auto hints、无 runtime asset roots；
- **adapter 复用自此前 blind e2e 已 accepted adapter**，本轮没有在 provider
  受限的情况下重新生成一个合格 adapter。因此这是“strict 动态只读验收”，
  不是“本轮从 discovery 重新生成 adapter 的完整 pipeline 验收”。

## 输入

- rootfs：`/home/vboxuser/cross-fw/asus-rt-ax86u-pro/rootfs` 的独立干净副本；
- binary：`usr/sbin/httpd`，SHA-256
  `6fc4777807a68229712aeb3b128660ea03063de8ab0e0a73f0835aa029ad0e0a`；
- 静态报告：`asus-rt-ax86u-pro-20261225/full-static-e2e/candidates/` 的 55 份
  `report.json`；
- 无 truth；
- adapter：此前 blind e2e 的 recorded accepted adapter，
  `docs/evidence/2026-12-26-asus-e2e/accepted_adapter.json`，
  SHA-256 `c075a6b8c71d1893fd43ced370148114f241aebf8fa1b3f663c37f876862d0d0`；
  actions 为 `prepare_runtime_dirs`、`copy_qemu_static`、`start_httpd`、
  `authenticated_request`；
- staged：同一 e2e 的 `staged_result.json`；
- 该 adapter 没有 shim、没有 `LD_PRELOAD`、没有 host runtime asset 复制；
  `copy_qemu_static` 属于普通 qemu-user 执行准备。

## strict 配置

```text
support_profile_enabled = false
runtime_profiles_enabled = false
auto_hints_enabled = false
hints = []
coverage_feedback_enabled = false
init_runtime_probe_enabled = false
firmagent_assist_enabled = false
service_identity_record = true
service_identity_gate = true
runtime_asset_roots = ""
```

动态执行前将 accepted adapter 在干净 rootfs 上重新执行并接受
（`max_rounds=1`，`chat=None`，不调用模型），然后以
`use_support_profile=False` 跑动态。结果：

```text
stage = dynamic_done
status = dynamic_done
record_count = 1
positive_count = 1
positive_functions = ["sub_8BCC0"]
verdict_totals = dynamic_crash: 1, all others: 0
dynamic_support_profile_enabled = false
dynamic_profiles_used = []
runtime_assisted = false
elapsed_s = 6.1
```

## 静态 → 动态入口

55 份静态报告里只有一个动态可测候选。`sub_8BCC0` 原来被
`review_candidate` 和 `dynamic_runner._queue_chains` 的 keep_count 门槛挡住：

- 函数级 decision 为 `review`；
- `keep_count=0`、`review_count=1`；
- 有明确映射端点 `/create_sdn_profile.cgi`；
- 存在可控 source 的 representative chain。

本轮通用修复了“纯 review 函数有映射端点、可控 source、但无 keep 链时永远
进不了动态验证”的门槛：

- `auto_batch.review_candidate` 接受 `review_count>0` 的 review-only 候选；
- `dynamic_runner._queue_chains` 不再要求 `keep_count` 必须大于 0；
- 生成 5 个 `input` 参数负载（64/200/512/1024/2048 字节）。

## 动态请求与收据

control 使用 accepted adapter 的健康 GET，而不是硬编码 `GET /`：

```text
GET /login.cgi
HTTP 200, no-crash
service_identity.verified = true
matched: /usr/sbin/httpd
binary SHA-256 = 6fc4777807a68229712aeb3b128660ea03063de8ab0e0a73f0835aa029ad0e0a
```

目标 chain：

```text
POST /create_sdn_profile.cgi
param = input
value_len = 64
status = crash
signal = SIGSEGV
service_identity.verified = true
matched: /usr/sbin/httpd (same SHA-256)
```

control 与 crash 请求的 identity 收据 2/2 verified；chain 因首个 64 字节负载
已崩溃而停止，后续 200/512/1024/2048 字节负载未发送。

## 本轮修复的通用 identity bug

第一次 ASUS 运行时出现 `service_identity.verified=false`，原因不是 listener
不在，而是 adapter 的启动 argv 为相对路径 `usr/sbin/httpd`：

- `init_runtime._binary_identity` 原先要求 `argv[0]` 必须以 `/` 开头；
- binfmt/chroot 进程的 `/proc/<pid>/cmdline` 可能保留相对 argv；
- 因此即使 `/proc/<pid>/root` 指向目标 rootfs、端口响应也是 `httpd/3.0`，
  `target_binary` 仍为空，identity 被错误报告为 false。

已修复为：相对 argv 在目标 firmware root 下用 POSIX 规则归一化
（如 `usr/sbin/httpd` → `/usr/sbin/httpd`），再解析二进制路径与 SHA。
新增单测覆盖 fake `/proc` 中相对 argv 的扫描。修复后以
`service_identity_gate=true` 重跑，control 和 crash 请求均 verified=true。

## 为什么 adapter 是复用的

本轮曾尝试在当前模型条件下从 discovery 重新生成 adapter，但均未得到可用结果：

1. DeepSeek API：`402 Insufficient Balance`；
2. 本机 CPU Qwen2.5-7B：discovery 的 facts 可提取，但 AdapterComposer
   请求约 2.4 万 token，超过 8K 上下文；生成速度约 0.4 token/s，最终超时；
3. 本机 Qwen2.5-3B、32K 上下文：可提取 `facts_extracted`，2000 token 上限下
   composer 截断；提高至 4096 + JSON 模式后虽产出 `adapter_proposed`，但内容
   语义无效（lighttpd、169.254.0.1、错误 JSON `/login`、步骤参数结构不符），
   pipeline 停在 `acceptance_required`。

因此本轮没有把一个无效新 adapter 当作验收结果，而是显式回退到此前 blind
e2e 中已经验证过、且不含 shim/runtime asset 的 ASUS accepted adapter。该
决策和所有失败尝试均保留在证据目录中。

## 验证与限制

- raw `evidence_validator`：`ok=true`、record/positive 计数一致；因为运行的是
 直接 runner（非 local pipeline wrapper），validator 警告
  `pipeline metadata is missing`；strict flags 由本轮 summary 与执行参数记录；
- ASUS **没有 truth**，所以 1 个 positive 是 discovery verdict，不能计算
  recall/precision；还需要人工复核和独立复现；
- 没有启用 support profile、runtime profile、auto hints 或外置 runtime
  assets；`runtime_assisted=false`；
- 该结果是 **strict 动态只读验收**，但不是“本轮 fresh discovery → accepted
  → dynamic”的完整 pipeline 验收。后者仍需要在可用模型或更好本地模型条件下
  重试。

## 测试

- Windows 全量（Round 35 当前基线）：`Ran 894 tests / OK (skipped=8)`；
- VM `tests.test_init_runtime`：27/OK（含相对 argv identity 新测试）；
- VM 全量：`Ran 894 tests / OK (skipped=2)`（补齐 VM 仓库的测试映射/
  `plugins`/`launcher.py`/`config.json` 后；Windows-only DPAPI 测试在 Linux
  显式 skip）；日志见
  `docs/evidence/2026-12-30-ten-hour-sprint/windows-full-tests-round35.log`、
  `.../vm-full-tests-round35.log`。

## 证据

- `docs/evidence/2026-12-30-asus-strict-acceptance/summary.json`
- `docs/evidence/2026-12-30-asus-strict-acceptance/result.json`
- `docs/evidence/2026-12-30-asus-strict-acceptance/dynamic-8bcc0.json`
- `docs/evidence/2026-12-30-asus-strict-acceptance/receipts.json`
- `docs/evidence/2026-12-30-asus-strict-acceptance/run.log`
- `docs/evidence/2026-12-30-asus-strict-acceptance/accepted-adapter-reused.json`
- `docs/evidence/2026-12-30-asus-strict-acceptance/staged-reused.json`
- `docs/evidence/2026-12-30-asus-strict-acceptance/validation-raw.json`
- `docs/evidence/2026-12-30-asus-strict-acceptance/reports/`（55 份输入静态报告）
- `docs/evidence/2026-12-30-asus-strict-acceptance/attempt-local-timeout/`
- `docs/evidence/2026-12-30-asus-strict-acceptance/attempt-local-7b-context/`
- `docs/evidence/2026-12-30-asus-strict-acceptance/attempt-local-3b-truncated/`
- `docs/evidence/2026-12-30-asus-strict-acceptance/attempt-local-3b-adapter/`
- `docs/evidence/2026-12-30-asus-strict-acceptance/attempt-identity-false/`
- 相关脚本与失败尝试脚本见同一 evidence 目录。
