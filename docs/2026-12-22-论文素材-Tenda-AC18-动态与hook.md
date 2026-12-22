# 论文素材：Tenda AC18 动态验证与 runtime hook

日期：2026-12-22。对象：Tenda AC18 V15.03.05.19(6318) 的 `httpd`
（SHA-256 `addecb1e2d5e7befe200b75d925c52d84f3d60db5f18c1071136648e0f70d388`）。

## 1. 一句话结论

Tenda AC18 的 333 个静态候选全部完成，34 个 keep 函数；按 AC15 的 35 个 CVE
truth 函数对照得到 **32/35**、keep 精度 **32/34**。随后对 keep 函数的
`dynamic_queue` 做动态验证：目前覆盖 **33/34 个函数、55/57 条 queue**，其中
**1 条链 `dynamic_confirmed`、8 条链 `dynamic_crash`、46 条链 `dynamic_no_crash`**，
剩余 1 个函数 `sub_7343C` 的 2 条 queue 未测。

## 2. 静态阶段数据（可做表格）

- 候选：overflow 294 + cmdi 72，去重 **333**
- 结果：keep 34、review 72、demoted 66、filtered 11、unresolved 150
- 链：总 1807、keep 198（该数是 `keep_count` 汇总；最终 keep 函数的链级 keep 为 140）
- 引擎：statement 272 / hybrid 61
- AC15 truth 35：keep 32、demoted 2、unresolved 1
- keep 精度：32/34 = 94.1%；CVE 召回：32/35 = 91.4%

## 3. 动态环境（方法描述）

- 用 prepared rootfs：`/home/vboxuser/ac15-rootfs`，内部运行 AC18 的
  `/bin/httpd-ac18`（原版 hash 同上）
- `cfmd` + `LD_PRELOAD=/lib/libnvram_shim.so`
- 虚拟网卡 `br0` 设置 192.168.0.1，bootstrap `/main.html`
- Mango 动态参数：`--host 192.168.0.1 --bootstrap /main.html --timeout 4
  --max-payloads 5 --no-retry`

## 4. 动态结果（可做结果表/图）

- 32 个正常 endpoint 函数 + 1 个 hook 函数 = 33 个函数
- 55 条 dynamic_queue：
  - dynamic_confirmed：1（`formSetIptv` chain 0，list → doSystemCmd）
  - dynamic_crash：8 条链，分属 5 个函数
    - formExpandDlnaFile chain 0/5（filePath → sprintf）
    - formWifiWpsOOB chain 3（index → sprintf）
    - fromAdvSetLanip chain 19（lanMask → strcpy）
    - GetParentControlInfo chain 0/1（mac → strcpy/fprintf）
    - setSmartPowerManagement chain 1/2（time → sprintf）
  - dynamic_no_crash：46 条链
- 尚未测：sub_7343C 2 条 queue（unverified）
- 所有 33 个 control 均 no-crash，env_broken=false

## 5. 动态端点的两个发现

### 注册名不等于函数名

通过 IDA 反编译 handler 注册函数 `sub_42210` 才找到：

- `formDLNAserver` 的注册名是 `SetDlnaCfg` → `/goform/SetDlnaCfg`
- `formSetQosBand` 的注册名是 `SetNetControlList` → `/goform/SetNetControlList`

这两个 endpoint 经 gdb handler 断点确认命中，然后动态运行都是 no-crash。之前
按函数名猜的 `/goform/DLNAserver`、`/goform/SetQosBand` 都是错的，可作为论文里
“endpoint 解析不能只靠命名启发式”的例子。

### 同名注册覆盖与二进制 hook

`WifiWpsStart` 这个注册名被调用了两次：先 `formWifiWpsStart`，后
`formStartWifiWps`；`sub_1FCF0` 遇到重复 key 时用后注册的 handler 覆盖原记录。
所以 HTTP 请求 `/goform/WifiWpsStart` 到不了原目标 `formWifiWpsStart`。

本地 hook 做法：

- 复制原 httpd 为 `httpd-hook-wps`
  （SHA-256 `f1f1de526455063d25cb8e19077edf5c681d53b1c75b304a9a0bab9c2fdf50d2`）
- 只改 file offset `0x35f8` 的 4 字节指针：
  `0x009C2BC (formStartWifiWps) → 0x009A42C (formWifiWpsStart)`
- gdb 复核：hook 前 handler 命中 0；hook 后每个请求 handler 命中 1
- 用 hook 版重跑 `formWifiWpsStart` 的 5 个 payload，结果 dynamic_no_crash，并
  因 handler 已确认可达，计入动态覆盖

这可以写成一个可复现的案例：**从静态注册表发现同名覆盖，再通过最小二进制
hook 恢复目标路径，最后用 gdb handler 计数证明 hook 生效。**

## 6. 还没跑完的 2 条 queue

`sub_7343C` 不是注册 handler，而是 `fromAdvSetMacMtuWan` 的子函数；后者在
`wans.flag` 非 0 时循环调用它。将 `sub_7343C` 映射到父 endpoint
`/goform/AdvSetMacMtuWan` 后，10 个请求均 no-crash，但 gdb reachability
对 `sub_7343C` 的 handler 命中 0（source getter 1）。写入 `wans.flag=2` 并
重启 cfmd 后仍为 0。所以这两条 queue 只记 unverified，不能写成 no-crash。

## 7. 证据索引

- 静态：`docs/evidence/2026-12-21-tenda-ac18-15030519/`
- 动态：`docs/evidence/2026-12-22-tenda-ac18-dynamic-full/`
  - summary: `tenda_ac18_dynamic_full_summary.json`
  - 33 份 dynamic.json: `dynamic_json/`
  - hook 证据: `tenda_ac18_hook_wps.json`、`hook_reachability_formWifiWpsStart.json`
  - 运行日志: `tenda_ac18_dynamic_full_run.log`
- 详细测试记录：`docs/2026-12-21-Tenda-AC18-15.03.05.19-测试记录.md`

## 8. 论文可用的记录模板（后续每次测试）

1. 日期 / 固件型号与版本 / 文件 SHA-256
2. 测试目的与假设
3. 输入（候选数、truth 清单）与工具配置
4. 方法：静态 / 动态 / hook / 环境准备
5. 结果表：keep、review、confirmed、crash、no-crash、unverified
6. 失败/异常及根因
7. 证据文件路径与 commit
8. 可直接引用的图和一句话结论
