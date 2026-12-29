# fwmap 动态部分对照与可借鉴点（2026-12-29）

审阅对象：同门 fwmap 的 `fwmap-full/fwmap-main/fwmap` 与 `fwmap-compare`，重点看
`dyn.py`、`webcheck_guest.py`、`webcheck.py`、`observation.py`、
`offline_runner.py`、`envdiff.py`、`health.py`、`reference_boot.py` 及相关
`docs/验收-*`、`docs/规划-动态检测下一阶段-*`、`docs/方案-主机报告与动态检测包分离-*`。

## 1. fwmap 做得好的地方

1. **观测不等于漏洞判定**
   - `CONFIRMED` 只表示“模型没找到它要的那种检查、规则放行”，首页仍写
     “疑似（优先核对）”；动态观察明确“不是漏洞验证”，不自动改判、不增加
     “已排除”。
   - `health.py` 把“本次观察到什么 / 支持哪些告警 / 没有运行时证据 / 未完成”
     分开写；模型从 7B 降级时标注“降级模型给出的排除降为疑似”。
2. **观测证据分层**
   - `webcheck_guest._request` 区分 `connected`、`sent`、`stage`
     （connect/send/read）、`status`、`bytes`、`content_length`、
     `truncated`、`sha256`、`elapsed_ms`，不是只有一个 `ok=False`。
   - `dyn.py` 明确区分 `crash` / `no-crash` / `no-listener`，并做对照组；
     `no-listener` 绝不写成 `no-crash`。
3. **环境准备留痕**
   - `webcheck_guest._layout/_prepare` 记录 `/var`、`/dev/null`、
     `nvram.conf`、执行位等准备动作的 before/after；`envdiff.compare` 区分
     `same_verified` / `conditions_differ` / `unknown_conditions`，条件不同
     不归因到单一变量。
4. **离线观察包的可信边界**
   - `observation.py` / `offline_runner.py` 区分主机报告、执行包、执行结果；
     manifest/文件 SHA-256 校验，bundle id / run id / profile / task 摘要
     核对，result 归还不直接改判词；重复导入有 execution id 概念；
     VM 只执行和取证，不判断漏洞。
5. **日志通道自检与资源一致性**
   - 请求前后写控制记录验证 syslog 通道，只取窗口新增行，按本次标记归属；
     通道/窗口不完整写“观察未完成”，不能把“没有记录”写成“没有事件”。
   - 对固件静态资源做完整应答与解包文件字节数 + SHA-256 比对，且处理
     `truncated` 和 `content_length`。
6. **整机/参考板观察**
   - `reference_boot.py` 支持 TinyEMU RV64 参考板的内核、PID 1、HTTP
     分阶段观察；作为全系统参考，不是商用路由器整机已验证。
7. **产品化报告**
   - 首页面向非命令行用户：查到了什么、本次观察到什么、还缺什么、下一步
     做什么；技术详情和证据可从首页回看。

## 2. 已存在于 mango-agent 的相似能力（避免重复造）

- `mango/observation/` 已有 `profile_health.py`、`dynamic_observe.py`、
  `profile_prepare.py`、`envdiff.py`、`observation.py`、`offline.py`、
  `offline_runner.py`、`login_observe.py`、`redaction.py`，已经具备：
  - 服务健康/资源 SHA-256 比对、页面分类、日志变化采集；
  - `prep` 准备变更记录、两次运行 env diff；
  - 离线 bundle 的 file manifest、SHA-256、bundle/task/profile/run 关联校验；
  - 日志通道自检、窗口归属、脱敏。
- `mango/dynamic/request_oracle.py` 已有“未到 handler/输入被拒不能当
  no-crash”的分类器。
- `mango/dynamic/evidence_validator.py` 已有 blind metadata、truth
  recall/precision、对照组/服务重启等校验。

因此不应整块复制 fwmap；重点吸收其证据粒度和产品化约束。

## 3. 本轮实际借鉴并落地

### transport 阶段证据（来自 fwmap `webcheck_guest._request`）

修改 `mango/dynamic/dynamic_runner.py` 的 `ServiceSession.request`：

- 增加 `connected`、`sent`、`http_status`、`transport` 字段：
  - `transport.connected`：TCP 连接是否建立；
  - `transport.sent`：请求是否完整 sendall；
  - `transport.stage`：`connect` / `send` / `read`；
  - `transport.http_status`、`bytes`、`content_length`、`truncated`、
    `elapsed_ms`。
- 修正一个真实语义问题：过去 `create_connection` 抛 OSError 时也设置
  `sent=True`，可能把“根本没发出去/根本没连上”归成 no-crash；现在只有在
  `sendall` 返回后才置 `sent=True`，连接失败按 no-listener，并保留阶段。

测试：

- 增加 connect failure 不被标为 sent、Content-Length 未满足记为 truncated、
  HTTP 状态/transport 字段断言；
- 全量测试：`Ran 768 tests / OK (skipped=4)`（设置 `MANGO_AC20_BINARY`；
  未设置时 skipped=5）。

## 4. 建议后续继续借鉴但本轮未做

1. **execution_id + 收据 + 幂等 attach**：fwmap 对同一 bundle 的多次执行有
   execution_id；mango 的 `offline.attach_result` 目前以 bundle_id 覆盖结果，
   可补执行编号、receipt 和重复导入不重复计数。
2. **home/health 报告的“观察 vs 告警支持”部分**：mango 有动态报告但没有
   fwmap 那样统一的“支持哪些告警/没有运行时证据”的逐项关联。
3. **模型降级保护**：fwmap 会把降级模型给出的“已排除”降为“疑似”；
   mango 若引入模型复核，应沿用这一约束。
4. **reference_boot 全系统观察**：TinyEMU 内核/PID1/HTTP 三段参考可作为
   驱动/nvram 依赖型固件的后续路线，但商用路由器整机冷启动仍需独立验收。
5. **更完整的 HTTP 身份校验**：fwmap 强调“先身份后结论”（pid/启动时间/
   二进制摘要）；mango 的 `control GET /` 可补服务实例身份记录。

## 5. 证据

- 代码：`mango/dynamic/dynamic_runner.py`（transport 字段与 sent 语义）
- 测试：`tests/test_dynamic.py`（TestServiceResponseRead 新增两项）
- 全量日志：`docs/evidence/2026-12-29-fwmap-dynamic-borrowing/full-test.log`
