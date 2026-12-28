# M32 strict-blind v8 复现与 DHMAPI pre-request 修复（Round 13）

> **Round 14 update**：v8 的 `sub_419930` 漏报已由通用相对 marker +
> rootfs marker 搜索修复；M32 v10 strict profile-less 为 2 records / 2 positive，
> truth tested 2/2（recall 1.0）。本文保留 v8 的可复现性与 DHMAPI 修复证据。

日期：2026-12-28。

## 复现结果

在 clean M32 rootfs 上用**当前 repo 代码**重新运行 strict profile-less：

- flags：`--no-support-profile --no-runtime-profiles --no-auto-hints`
- metadata：`profile_assisted=false / support_profile_used=false /
  runtime_profiles_used=0 / auto_hints_used=false / hints=0`
- attempt1 `start_httpd_service` 失败 → probe adoption 补齐
  csmanuds/mtd3/br0/mode patch/wait_port
- attempt2 **accepted**
- **dynamic_done：2 records / 1 positive / 47.0s**
- host 自动推导：`192.168.123.254`
- M4 validator：`ok=true / blind_evidence=true`
- 离线 truth：`tested_truth=2 / tp=1 / recall=0.5 / precision=null`
  （missing `sub_419930`；scenario-only `sub_423160` 未测）

## 为什么需要 DHMAPI pre-request 修复

Round 12 的 M32 v7 虽然成功，但当时 VM 上的 `new_firmware_runner` 仍是较早版本：
它把 action 名含 `auth` 的 POST 都当成登录，因此恰好复用了 M32 的
DHMAPI Login。当前 repo 已把 action-name 判定收紧为 login/logon/signin，
如果不再修复，v7 的成败将不可从当前代码复现。

Round 13 改为协议级识别：

- method=POST 且 `API-ACTION: Login` / body 含 `<Login>` / `loginpassword`
  → 识别为登录请求；
- `_accepted_auth_pre_requests` 保留 `dhmapi_without_login`；
- `dynamic_pre_requests` 新增 `dhmapi_without_login` 字段，在
  `build_requests()` 每次渲染时调用 `without_login_auth()` 生成新鲜的
  `API-AUTH` header（加密值带时间戳，不能在 build 时复用旧值）。

注意：v8 模型生成的 accepted adapter 没有提供 `dhmapi_without_login`，所以该次
dynamic pre-request 没有 API-AUTH header；DHMAPI login 仍被正确识别/复用，
v8 成功也说明当前代码不依赖旧的 action-name 兜底。带 `dhmapi_without_login`
的 API-AUTH 生成由单测覆盖。

## truth 与剩余缺口

- `sub_417280`：`dynamic_confirmed`，命中
- `sub_419930`：`dynamic_no_crash`，依旧漏报
- `sub_423160`：scenario-only，不在 report 队列

因此 M32 truth recall 仍是 **1/2 tested**，不是 100%。v8 dynamic 中
`/flupl/nodered` 返回 202/500、未出现 marker；下一步需要检查
marker/command 长度或 M32 专属运行时条件，而不是把 no-crash 当安全。

## 验证

- full suite：**698 passed / 4 skipped**
  （`runs/unittest-round13-dhmapi-full.txt`）
- targeted：70 tests pass
- 新单测：
  - `test_dhmapi_without_login_adds_fresh_api_auth`
  - `test_auth_pre_requests_recognizes_dhmapi_login`
- 证据：
  - `docs/evidence/2026-12-28-m32-strictblind-v8/`
  - `docs/evidence/2026-12-28-m4-evidence-validator/m32-v8-validate.json`
  - `docs/evidence/2026-12-28-m4-evidence-validator/m32-v8-truth.json`
- 6 case 最近一次完整回归仍是 Round 10 的 **21/22**。
