# 通用 entry_chain 修复：named `*_main` multicall 入口

日期：2026-12-24。

## 问题

DIR-816L 2.06.B01 `htdocs/cgibin` 是多入口 CGI：`hnap_main`、`genacgi_main`、
`soapcgi_main` 等是 `*_main` 符号，通过全局函数指针/分发表被选择，没有普通
code caller。当前 `entry_chain.role()` 只查注册调用、route 字符串和代码 xref
caller，于是把它们的 4 / 2 / 3 条 keep 链都判为
`entry_role=unreachable`，filter 成 `filtered/no-entry-chain`，dynamic_queue=0。

公开 CVE 显示这 3 个函数确实是 HTTP 入口（CVE-2025-9727/13191/13189、2026-151771
和 HNAP HTTP_SOAPACTION 线索），所以这是 false-negative 通用规则缺口。

## 通用修复

`mango/rules/entry_chain.py` 新增 `_named_multicall_entry(ida, name, address)`，
放在 `role()` 的 registration / table 检查之后、code caller 爬取之前：

- 名字必须以 `_main` 结尾
- 排除普通 `main`
- 该函数必须至少有一个 **data xref**（函数指针表）、不是 code caller
- 命中后返回 `role=handler`, `strategy=named-main`, `confidence=low`, `via=name`

这不是固件名/地址/黑名单规则；只是 multicall CGI 的常见符号+分发表结构。
合成测试 `tests/test_entry_chain.py` 覆盖：

- `*_main` 有 data xref → handler/named-main
- `*_main` 没有 data xref（或只有 code xref）→ unreachable
- 普通 `main` / 非 `_main` 名字 → 不命中

## 实测效果（DIR-816L 2.06 cgibin）

- `hnap_main` 0x4124c0 → keep 4、dynamic_queue 2、handler/named-main
- `genacgi_main` 0x40f188 → keep 2、dynamic_queue 2
- `soapcgi_main` 0x40e83c → keep 3、dynamic_queue 2

（之前分别为 filtered/no-entry-chain，queue=0。）

## 测试与回归

- 全量：**376 tests OK (skipped=2)**
- 旧 AC15 truth35、AC20 truth19、AC18 v6 共 387 份 report 中，
  没有函数名以 `_main` 结尾（除 main），所以该 heuristic 不改变既有判定；
  本轮没有重跑全量静态。
- `authenticationcgi_main`（review 13）与 `scandir_main`（review 8）仍是
  unresolved-source，下一轮继续。
