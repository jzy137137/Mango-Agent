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
  - **15 条**带 `request.executable=true`，可被 planner 自动消费
  - 其余 13 条仍是 hint-only：D-Link 2.06 的 SOAP/GENA/SSDP、R32、M32、
    DIR-816L 2.5.3、LN1400 和 AC18 WPS hook 等还需要各 transport/字段模型

## 2. 从 hint 到实际请求

`mango/dynamic/trigger_recipes.py` 新增：

- `source_param_matches`：支持简单 `*` 通配
- `recipes_for_queue_item`：按 handler、chain_index、source_param 匹配
- `select_recipe_for_queue`：只选择 `request.executable=true` 且 target 为
  简单绝对路径的配方；hint-only 配方不会被自动执行

`mango/dynamic/dynamic_runner.py` 的新 `use_recipes` 路径会：

1. 对每个 `dynamic_queue` 条目选 recipe
2. 用 recipe 的 target 覆盖通用猜路径
3. 把 recipe 的 `pre_requests` 拼到该链的发包前（`dynamic_pre_requests` 渲染）
4. 如 CLI 未给 `--auth`，用 recipe 的默认 `auth` 生成 Basic Auth
5. 结果中的 `recipe_id` / `request_source` 记录实际用的配方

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

## 4. 真实运行尝试与边界

在 Ubuntu 2204 VM 内复制当前代码和 AC18 的 dry-run report，尝试对
`formGetSysToolDDNS` 做 recipe 驱动 live dyn：

- 当前 VM 用户 uid=1000，不能 `chroot`；运行回退到 `qemu-arm-static`
- VM 重启后没有 `192.168.0.1` 网络 alias，服务报 `端口 80 没起来`
- 结果：`no-listener`，2 条 `dynamic_unverified`，**失败，不是 dynamic_crash**，
  也不计入效果证据
- 此前成功动态结果的环境是 `chroot+qemu-arm`、host=192.168.0.1、
  bootstrap=/main.html

因此本轮“效果已测”准确说是：

- **已实测**：真实旧 Study 报告上的请求生成/路径/pre-request/auth 差异
  （before → after，20/20 个历史成功链均命中可执行 recipe）
- **未实测**：新的 recipe 消费代码在 qemu 中是否再一次得到 SIGSEGV/命令执行；
  需要 root/chroot + 192.168.0.1 alias + prepared rootfs 后才能证明

不能把 dry-run 或 no-listener 说成“live trigger 成功”。

## 5. 测试

- 新增 executable selector / wildcard / chain filter 测试
- 新增 runner 测试：recipe 覆盖 path、预请求执行、Authorization、recipe_id 记录
- `tests.test_dynamic_trigger_recipes`, `tests.test_dynamic_planner`,
  `tests.test_dynamic`：41 tests OK（skipped=1）
- 后续全量测试结果记在最终回归日志中
