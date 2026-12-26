# DeepSeek Analyst Harness 模块（正式版）

日期：2026-12-26。

适用场景：**已获授权的高校固件安全测试/漏洞研究**。只在隔离的 Linux VM + 本地
rootfs 副本上运行；不要对未授权网络设备使用。

## 模块

- 代码：`mango/dynamic/deepseek_analyst.py`
- 测试：`tests/test_deepseek_analyst.py`（6 个）
- 负责：DeepSeek API 工具循环 → 诊断 adapter 失败 → 自动修复/自动入口
  fallback → 直到 `http_status 200` accepted

## 两个工具

| 工具 | 作用 |
|---|---|
| `shell` | 在 rootfs 旁边跑诊断命令（默认本地 `bash -c`） |
| `submit_adapter` | 带 snapshot 执行完整 adapter，返回压缩结果 |

## 确定性自动修复（不靠模型想起来）

`DeepSeekAnalyst._execute()` 自动做：

1. **缺失设备文件**：failure 文本含 `...: No such file or directory`（如
   `/dev/nvram`）→ 在 adapter 开头插入空文件 `write_text`
2. **wait_port timeout**：把 `wait_port` 的 `timeout` 提到 40 并重跑
3. **HTTP 入口 fallback**：`authenticated_http_request` 报 `RemoteDisconnected`
   时依次试 `/login.cgi`、`/index.asp`、`/login.asp`、`/index.html`、
   `/Main_Login.asp`

始终固定 `acceptance=[{"kind":"http_status","status":200}]`，防止模型自己把
验收条件改弱。

## CLI

```powershell
python -X utf8 -m mango.dynamic.deepseek_analyst `
  --rootfs D:\vm\rootfs `
  --initial-adapter runs\runtime-agent-smoke\ac68u_adapter1b.json `
  --config config.hybrid-deepseek.json `
  --ledger runs\deepseek-analyst-ledger.json `
  --result runs\deepseek-analyst-result.json `
  --max-rounds 30 `
  --max-total-tokens 300000
```

- 需要可用的 DeepSeek key（`agent.model_settings` 会读 DPAPI/环境）。
- `--acceptance` 可传 JSON 数组覆盖默认 `http_status 200`。
- `--temperature` 默认 0.25（避免 deterministic 重复）。
- 实际执行 adapter/snapshot 需要 **Linux**（qemu-user/chroot）；Windows 上通常
  只做单元测试，动态 run 建议在 VM 里跑这个模块。

## Python API（远程 VM / 自定义执行环境）

```python
from mango.dynamic.deepseek_analyst import DeepSeekAnalyst
from mango.dynamic.online_client import OnlineChatClient

chat = OnlineChatClient(config, max_calls=30, max_total_tokens=300000,
                        ledger_path="runs/analyst-ledger.json")

analyst = DeepSeekAnalyst(
    rootfs, config, initial_adapter, chat,
    attempt_fn=my_attempt_fn,   # (adapter)->result；可走 SSH/VM
    shell_fn=my_shell_fn,       # (command)->{exit_code,stdout}
    max_rounds=30,
)
result = analyst.run()
print(result["status"], result["usage"])
```

`attempt_fn` / `shell_fn` 可注入，方便接到 SSH VM、容器或自己的 snapshot 层。
未注入时默认用本地 `AdapterExecutor` + `bash`。

## 结果对象

- `status`: `accepted` / `budget_exhausted`
- `turns`: 模型调用轮数
- `adapter`: 最终（含自动修复后的）adapter
- `events`: 每次 tool 调用/失败/自动修复记录
- `usage`: `{calls, total_tokens, usages}`
- `messages`: 完整对话 transcript

## 试验数据（AC68U，严格版）

- fresh rootfs，无 AC68U 专项 hints，无人工 nudge/路径提示
- **18 calls / 192,077 tokens**
- 4 次 submit：自动补 `/dev/nvram` → 两次自动提高 wait_port timeout →
  自动入口 fallback `/` → `/login.cgi` → **HTTP 200 accepted**
- 证据：`docs/evidence/2026-12-26-deepseek-analyst-v4-strict-ac68u/`
- 提交：`3d6c931`

## 已知边界

- 目前只在 ASUS RT-AC68U 上做过完整盲测；其它系列需要另行验证。
- 成本 192k tokens，未达 50k 目标；成本优化仍是后续工作。
- `auto_repair` 规则是通用启发，不保证适配所有固件；模型仍负责探索。

## 测试

```powershell
python -X utf8 -m unittest tests.test_deepseek_analyst -v   # 6 passed
python -X utf8 -m unittest discover -s tests -p "test_*.py" # 522 passed / 4 skipped
```


## 跨固件严格盲测（2026-12-26）

- DIR-825 Rev.B: **accepted**，16 calls / 130,153 tokens（`/login.asp` → fallback `/login.cgi`）
- DIR-816L: budget_exhausted（27 calls / 412,300，xmldb daemon 参数未收束）
- Tenda AC18: budget_exhausted（20 calls / 193,951，wait_port timeout）
- 详见 `docs/2026-12-26-DeepSeek-Analyst-CrossFirmware.md`
- 通用修复（action 名称不再硬编码、远程 rootfs 路径 resolve、ELF→qemu 自动修复）已加测试


## 自动上下文压缩（成本优化）

- `DeepSeekAnalyst(..., compact_chars=12000)` / CLI `--compact-chars 12000`
- 超阈值时压缩成 state（current adapter、recent attempts、last_tool、shells_since_submit）
- DIR825 strict：**5 calls / 14,159 tokens accepted**（对比 16 calls / 130,153）
- 注意：阈值必须大于压缩后 state 字符数，否则每轮重复压缩会丢 `shell_blocked` 信息


## 新增自动修复（后补）

- `_auto_xmldb_repair`：chroot_exec xmldbc 失败时，自动读 image_sign，
  插入 `xmldb -d -n <sign> -t` + `/var/run/xmldb_sock` + br0 192.168.0.1，host 改为 192.168.0.1
- `_auto_learned_profile_repair`：按 rootfs signature 匹配 `runtime_profiles_learned.json`
  并应用 `template_actions`（Tenda cfmd/nvram profile）
- `_auto_repair` wait_port：已经到 40 时不再重复 raise timeout
- 结果：DIR-816L 5 calls / 23,746 tokens accepted；Tenda 5 calls / 22,351 tokens accepted


## 最新回归修复

- preflight qemu 相对路径 → `/usr/bin/qemu-arm-static`
- dev/nvram 插在失败 action 内 `nvram commit` 前；同时补 `tmp/var/run`、`tmp/var/log`
- wait_port timeout 后自动 copy `rom/etc/openssl.cnf`
- auto-repair 上限 8 + 防重复 reason
- 四系列 fresh 回归全部 accepted：AC68U 2c/5,481；DIR-825 6c/14,953；
  DIR-816L 2c/5,089；Tenda 4c/11,572；全量 531 passed / 4 skipped


## Edimax / DIR-615 补齐

- learned runtime profile 现在在 acceptance_failed 也会匹配并应用
- preflight missing executable：qemu argv 剥离 / find rootfs 找实际 httpd 路径
- `var/run/httpd.pid: Not a directory` → 修 var 为目录
- `chroot_exec` TimeoutExpired → 转 start_process
- 最终 6 系列（AC68U、DIR825、DIR816L、Tenda、Edimax、DIR615）全部 accepted，
  全量 535 passed / 4 skipped
