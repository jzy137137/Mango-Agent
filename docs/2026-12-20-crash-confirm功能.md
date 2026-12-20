# 新增 `agent.py crash-confirm`：dynamic_crash 的重复确认阶段

日期：2026-12-20。`dynamic_runner` 的首次运行只负责发现：同一条链试一组
payload，出现一次崩溃就记 `dynamic_crash`。新增独立的第二阶段 `crash-confirm`，
用来确认这条 crash 是否可重复；它不修改原静态 report，也不把 crash 误写成
命令执行确认。

## 用法

```bash
python -X utf8 agent.py crash-confirm <study_dir> \
  --repeats 3 --auth admin:1234 [--only 函数名子串]
```

- 输入 directory 必须已经有 `dynamic.json`（先跑 `agent.py dyn`）。
- 从 `dynamic.json` 里挑 `verdict=dynamic_crash` 的链。
- 对每条链复制原 Study report，但 `dynamic_queue` **只保留这一条 crash 链**；
  在 `<study_dir>/crash-confirm/chain-<i>-repeat-<n>/` 里每次重起一个服务跑。
- 默认 `repeats=3`；未显式给的 binary/rootfs/arch/host/port/cmd/check/
  max_payloads/timeout 等默认沿用 `dynamic.json` 的 `measurements`。
- **`--auth` 不写入报告**，因为 dynamic measurements 本来不保存凭据，需要重新提供；
  同时支持 `--bootstrap`、`--one-shot`、`--no-retry`、`--allow-stale`。

输出写在 Study 目录下：

- `crash_confirm.json`：每条链的每次尝试、`verdicts`/`counts`/`control`、
  `env_broken`、`crash_rows`（signal、payload length）、`outcome`
- `crash_confirm.md`：简表

## 判定

每次尝试只有在对照组为 `no-crash` 且 `env_broken=false` 时才计入有效判定：

| outcome | 含义 |
|---|---|
| `reproducible_crash` | 3/3 重复都出现 `dynamic_crash` |
| `intermittent_crash` | 至少一次 crash，但不是每次 |
| `unreproducible` | 重复都是 `dynamic_no_crash` |
| `unverified` | 没有 crash 且是 `dynamic_unverified`（例如错误页/环境无法判定） |
| `inconclusive` | 有 runner 异常、对照组不是 no-crash 或 env_broken |

**边界**：`reproducible_crash` 只说明同一请求可重复触发进程崩溃（DoS 类），
不等于已确认 RCE；不提供崩溃 PC/调用栈，根因仍需其他调试手段。

## 实测

在 VM 中对已有 `dynamic_crash` 的 Edimax `formL2TPSetup` Study
（0x4617e8，L2TPUserName -> strcat）执行新 CLI：

```bash
python -X utf8 agent.py crash-confirm <study_dir> --repeats 3 --auth admin:1234
```

结果：3/3 次均 `SIGSEGV`，结果 `reproducible_crash`；原手动复核的 5 条链也
用同一判定模型记录（`formPPTPSetup` 2/3，其余 3/3）。实测输出：
[edimax_formL2TPSetup_cli_crash_confirm.json](evidence/2026-12-20-edimax-crash-confirm/edimax_formL2TPSetup_cli_crash_confirm.json)。

## 代码与测试

- 新模块：`mango/dynamic/crash_confirm.py`
- CLI：`agent.py crash-confirm`
- 新测试：`tests/test_dynamic_crash_confirm.py` 9 项，覆盖 5 种 outcome、
  单链 `dynamic_queue` 隔离、默认沿用 measurements、校验前置条件与 only 过滤。
- 全量测试：**327 tests OK（skipped 2）**。
