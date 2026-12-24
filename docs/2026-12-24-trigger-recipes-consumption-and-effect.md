# trigger_recipes 的消费与效果验证（2026-12-24）

上一轮结束时，动态 planner 只会产生 `recipe_hints`，真正执行仍走通用猜测路径。
这次把 AC18 和 Edimax 剩余的动态成功方法补齐，并让 planner 实际消费配方。

## 1. 配方补到 28 条

- AC18 从 5 条补到 **10 条**
  - 新增 `formExpandDlnaFile`、`formWifiWpsOOB`、`fromAdvSetLanip`、
    `GetParentControlInfo`、`setSmartPowerManagement`
  - 原有两条 pre-request 配方从 GET 改为 POST（与当时的真实 request 一致），
    并支持 `adv.ddns1.*` 通配
  - `formWifiWpsOOB` 只绑定成功崩溃的 chain_index=3；同一函数的 chain2 未命中
- Edimax BR-6478AC V2 v1.23 新增 **6 条**：
  - formL2TPSetup、formPPTPSetup、formAccept、stainfo、mp、
    formStaDrvSetup
- 统一目录仍为 `data/dynamic-trigger-recipes/`，合计 **28 条**
  - 截至最后更新 **28 条全部 executable**，可被 planner 选择：
    - 20 条普通 HTTP builder（AC18 10、Edimax 6、R32 3、M32 1）
    - 6 条 raw_http：2.06 的 SOAP/GENA/scandir 与 DIR-816L 2.5.3 multipart
    - 1 条 raw_udp：2.06 SSDP M-SEARCH
    - 1 条 raw_lua：LN1400 函数级调用

## 2. 从 hint 到实际请求

`mango/dynamic/trigger_recipes.py` 新增：

- `source_param_matches`：支持简单 `*` 通配
- `recipes_for_queue_item`：按 handler、chain_index、source_param 匹配
- `select_recipe_for_queue`：按 handler/chain_index/source_param 选择
  executable 配方；当 handler+chain 只留下唯一 recipe、而 Study 的
  source_param 只是 REQUEST_URI 等泛化形式时允许 handler fallback
- raw_http / raw_udp / raw_lua：分别按记录的精确请求、UDP M-SEARCH 或 Lua
  harness 执行；selection 只接受带 `executable=true` 且形状有效的 recipe

`mango/dynamic/dynamic_runner.py` 的新 `use_recipes` 路径会：

1. 对每个 `dynamic_queue` 条目选 recipe
2. 用 recipe 的 target 覆盖通用猜路径
3. 把 recipe 的 `pre_requests` 拼到该链的发包前（`dynamic_pre_requests` 渲染）
4. 如 CLI 未给 `--auth`，用 recipe 的默认 `auth` 生成 Basic Auth
5. 结果中的 `recipe_id` / `request_source` 记录实际用的配方

另外的 adapter：

- `raw_http`：精确 method/path/headers/body，支持 `<600x A>` 这类证据占位符
  展开，并重算 Content-Length
- `raw_udp`：把 SSDP headers 转成 M-SEARCH datagram，`run_udp_request` 发送；
  recipe 的 marker evidence 自动作为 effect 检查路径
- `raw_lua`：`lua_runner.py` 在 chroot+qemu-arm 下生成 Lua harness，调用
  `setup.stopBlinkingNodeLed`，marker 出现才算 exec-confirmed
- `request.requires_hooks`：planner 的 `use_recipes=True` 会由 runner 自动
  收集并应用 hook 文件（不再只能手工 `--hook-file`）
- `request.auth_flow=dlink_webaccess_v1`：调用 `/dws/api/Login` 的
  uid+challenge，HMAC-MD5 提交，拿到 uid cookie；随后 `login_plaintext`
  pre-request 升级为 portal session

`mango/dynamic/dynamic_planner.py`：

- 有命中 recipe hint 时，dyn action 的 kwargs 自动带 `use_recipes=True`
- recipe 字段仍是**提示/请求形状**，不是证据；是否触发仍由实际请求结果决定

CLI 也可显式使用：

```text
python -X utf8 agent.py dyn <study> --rootfs <rootfs> --arch armel --use-recipes
```

另外修复了 `run_for_folder` 自动定位 rootfs 后把 `Path` 写进 JSON 的
`WindowsPath is not JSON serializable` 问题（存字符串），以及 dry-run
现在会预览 recipe 的预请求步骤（status=not-run，不是动态证据）。

## 3. 实测效果（真实的旧 Study 报告 + dry-run）

对 `runs/tenda-ac18-20261221/full-static-v6` 里的 9 个 AC18 成功函数实际
Study report 做 before/after，dry-run 只生成请求不发包。历史成功路径来自
当时的 `dynamic.json`。

- 这 9 个函数一共有 17 条 dynamic_queue
- 历史 `dynamic_crash`/`dynamic_confirmed` 成功链为 **13 条**
- 使用 `--use-recipes` 后 **13/13** 命中可执行 recipe
- **修复前 11/13 的通用路径与历史实际触发路径不一致**
  （例如 `formGetSysToolDDNS` 变成 `/goform/formGetSysToolDDNS`，
  `sub_7343C` 变成 `/goform/sub_7343C`）
- **修复后 13/13 的生成路径与历史成功路径一致**
- 自动补出了 **4 条 pre-request**：formGetSysToolDDNS 两条、
  formGetPortStatus 一条、sub_7343C 一条
- 具体例：
  - formGetSysToolDDNS：before `/goform/formGetSysToolDDNS` → after
    `POST /goform/GetDDNSCfg` + `POST /goform/setcfm`
    （`name0=adv.ddns1.type`、`value0=A...`）
  - sub_7343C：before `/goform/sub_7343C` → after
    `POST /goform/AdvSetMacMtuWan` + setcfm `wans.flag=2`

对 Edimax 6 个动态成功函数：

- 历史成功链 **7/7** 命中 recipe
- 通用路径本来就正确（7/7 与历史一致），recipe 没有改变 path
- **7/7** 自动带上了 `Authorization: Basic ...`（之前 dry-run 无 auth）
- 说明 Edimax 配方主要补的是认证前置和具体参数，而不是猜路径

完整 per-chain 数据：

[recipe-consumption-effect/summary.json](evidence/2026-12-24-recipe-consumption-effect/summary.json)

## 4. 真实 qemu 复验：从 no-crash 到 2×dynamic_crash

先说明失败尝试：VM 重启后以 uid=1000 直接运行，回退到 `qemu-arm-static`，
服务报 `no-listener`（2 条 dynamic_unverified）；这**不是漏洞证据**。

后来在 VM 内用未特权 user+net namespace（`unshare -Urn`）模拟 root 能力，
创建 `br0` dummy 192.168.0.1/24，启动 chroot 里的 cfmd，并设置
`QEMU_SET_ENV=LD_PRELOAD=/lib/libnvram_shim.so`，同时在请求中带
`/main.html` bootstrap。此时运行为 `chroot+qemu-arm`。

对同一 AC18 `formGetSysToolDDNS` Study 报告做真实 live before/after：

- **不使用 recipe**（不传 `--use-recipes`）：
  - 2 条链都是 `dynamic_no_crash`
  - 走通用猜测路径、无 pre-request
- **使用 recipe**（`--use-recipes`）：
  - 2 条链都是 **dynamic_crash / SIGSEGV**
  - 两条都先发 setcfm（`adv.ddns1.type` / `adv.ddns1.user`），pre-request 为 no-crash，然后触发 crash
- **实际 deterministic planner**（不是 CLI 手动）：
  - 在 VM 内对干净报告调用 `dynamic_planner.run_for_folder(...)`
  - 第 1 步 dyn：`ok=true`、`use_recipes=true`、2 条 recipe_hints
  - 产出的 dynamic.json：2 条 `dynamic_crash`，两条 `recipe_id` 都是
    `tenda-ac18-formgetsystoolddns-pre-request`

证据：

- `evidence/2026-12-24-recipe-consumption-effect/ac18-77c84-before-live-dynamic.json`
- `evidence/2026-12-24-recipe-consumption-effect/ac18-77c84-after-live-dynamic.json`
- `evidence/2026-12-24-recipe-consumption-effect/ac18-77c84-planner-live-planner.json`
- `evidence/2026-12-24-recipe-consumption-effect/ac18-77c84-planner-live-dynamic.json`

边界：这次只再复现了已有的 CVE-2026-154141 家族。它证明 recipe 消费让
“按 handler/source 自动选择真实请求形状”生效（before 0 crash → after
2 crash），**不是新漏洞**；也不能把无效的 no-listener 当作触发。

## 5. 剩余 13 条适配器的对齐结果

对真实 Study report 做 dry-run（只生成请求，不代表已触发）：

- 2.06 的 SOAP(2)、GENA(2)、SSDP(2)、scandir(2)，加 DIR-816L 2.5.3
  multipart(1)：9 个队列项全部选中 recipe；9 个都从通用猜测路径变为记录
  中的方法/目标/端口；scandir 带 1 条 login_plaintext pre-request；
  SSDP 生成 2 条 raw UDP M-SEARCH。
- R32 fpath + 两个 upload、M32 两个 upload：5 个队列项全部选中；fpath 生成
  `API-ACTION`/`API-AUTH` 和 fpath query；upload 生成 multipart callback
  name；路径原本已正确。
- 合计 14/14 个实际队列项被选择，9 个路径发生变化，2 条 pre-request，2 条
  UDP 数据报。原始 rows 在
  [extra-adapters-dryrun.json](evidence/2026-12-24-recipe-consumption-effect/extra-adapters-dryrun.json)

其他类型验证：

- **Lua**：通过新 `lua_runner.py` 在 VM 的 `unshare -Urn` chroot+qemu-arm 中
  真实运行 LN1400 `setup.stopBlinkingNodeLed`。delayTimer payload
  `0; touch /tmp/ln1400_pwn_by_delaytimer` 返回 `exec-confirmed`；
  control `0; true` 为 `no-crash`，marker_hit=false。
- **WebAccess auth_flow**：单测验证 GET `/dws/api/Login` → HMAC-MD5 digest →
  POST login → session cookie；未在 VM 对 2.06 完整重跑（其 httpd runtime
  还没重新搭建）。
- **runtime hook**：WPS recipe 已 executable，runner 会从
  `request.requires_hooks` 自动收集并应用 hook；单元测试验证 recipe 选择
  和 hook 字段。

## 6. 测试

- 新增 executable selector / wildcard / chain filter / handler fallback 测试
- 新增 raw HTTP（SOAP/GENA）、raw UDP、Lua harness render、WebAccess auth_flow 测试
- 新增 runner 测试：recipe 覆盖 path、预请求执行、Authorization、recipe_id 记录
- `tests.test_dynamic_trigger_recipes`, `tests.test_dynamic_planner`,
  `tests.test_dynamic`：48 tests OK（skipped=1）
- 全量：**402 tests OK, skipped=2**
