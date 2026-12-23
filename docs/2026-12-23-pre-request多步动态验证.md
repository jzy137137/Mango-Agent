# pre-request：配置写入 → 后续触发请求的多步动态能力

日期：2026-12-23。

## 1. 为什么需要

`CVE-2026-154141` 和 `sub_7343C` 都不能靠一条请求直接打到漏洞：

- `formGetSysToolDDNS` 先要通过 `setcfm` 写 `adv.ddns1.*`，再请求
  `/goform/GetDDNSCfg` 才会把配置值读进栈缓冲区
- `sub_7343C` 先要通过 `setcfm` 写 `wans.flag=2`，父函数
  `fromAdvSetMacMtuWan` 才会循环调用到它

之前这两种都依赖手写脚本。现在做成通用的 `--pre-request-file`。

## 2. 用法

```text
python -X utf8 agent.py --config <config> dyn <run_dir> ... \
  --pre-request-file runs/.../pre-requests/sub7343C-wans-flag.json
```

`dyn` 会在每条由 `dynamic_queue` 生成的 payload 请求之前，先在同一服务会话
（同一个 qemu-arm 进程）里发送 pre-request steps。

## 3. 文件格式

`schema` 是 `mango-dynamic-pre-request/1`：

```json
{
  "schema": "mango-dynamic-pre-request/1",
  "name": "...",
  "description": "...",
  "steps": [
    {
      "method": "POST",
      "path": "/goform/setcfm",
      "fields": {
        "save": "1",
        "name0": "wans.flag",
        "value0": "2"
      }
    }
  ]
}
```

也支持 `body` 字符串。

模板变量：

- `{{value}}`：当前 payload 的原始值
- `{{value_q}}`：URL 编码后的 payload
- `{{source_param}}`：当前 dynamic_queue 的 source 参数名
- `{{function}}`
- `{{endpoint}}`
- `{{param}}`

`fields` 会用 `urlencode` 生成 body，并自动重算 `Content-Length`。

## 4. 验证

### sub_7343C（原版 httpd，不用 hook）

pre-request 文件：
`runs/tenda-ac18-20261221/pre-requests/sub7343C-wans-flag.json`

- `dyn --pre-request-file ... --max-payloads 3`：
  - chain 0 `wanMTU=512B`：SIGSEGV
  - chain 2 `wanSpeed`：no-crash
  - 结果：dynamic_crash 1、dynamic_no_crash 1
- crash-confirm repeats=3：`intermittent_crash`（3 次中 2 次）

### formGetSysToolDDNS（CVE-2026-154141）

pre-request 文件：
`runs/tenda-ac18-20261221/pre-requests/set-ddns-source-value.json`

- `setcfm` 的 `name0={{source_param}}`、`value0={{value}}` 会写当前 chain
  的 `adv.ddns1.type` / `adv.ddns1.user`
- `dyn --pre-request-file ...`：
  - 两条 chain 的 64B payload 都触发 **SIGSEGV**
  - dynamic_crash 2、dynamic_no_crash 0
- crash-confirm repeats=3：两条都 **3/3 reproducible_crash**

## 5. 其它行为

- 每个 payload 前重复执行 pre-request steps，适合“写配置再触发”的状态型链
- 任一 pre-request 返回 `crash` / `no-listener` / 其他非 no-crash 时，该 row
  记为 `env-broken` 或相应状态并停止该链，不会继续把触发请求当 no-crash
- `dynamic.json` 的 `measurements.pre_requests` 保存完整序列；
  `results[].rows[].pre_requests` 保存每次实际发送的设置请求和结果
- `crash_confirm` 会从 measurements 继承 `pre_requests`，多步 crash 也能
  做 repeats=3 确认
- 目前不支持与 `--one-shot` 同用（多步需要共享服务会话，会显式报错）

## 6. 测试

`tests/test_dynamic_pre_requests.py` 和新加的 `tests/test_dynamic.py` 用例覆盖：

- 模板渲染、fields → urlencoded body、Content-Length 重算
- 非法 schema / path
- pre-request 在 payload 前执行
- pre-request crash 时 trigger 不发送，row 记 env-broken，链 verdict 不会
  变成 dynamic_no_crash
- crash_confirm 继承 pre_requests

全量离线测试：**365 passed，2 skipped**。

证据：
`docs/evidence/2026-12-22-tenda-ac18-dynamic-full/pre_requests/`、
`dynamic_json/formGetSysToolDDNS.dynamic.json`、
`dynamic_json/sub_7343C.dynamic.json`。
