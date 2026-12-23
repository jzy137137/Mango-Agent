# 通用 statement_taint 修复：profile return_sources 生效

日期：2026-12-24。

## 问题

DIR-816L 2.06.B01 的 `authenticationcgi_main`（CVE-2025-13188）里，Password
来自：

```c
parse_uri(..., "password");
v5 = sobj_get_string(...);
strcpy(v43, v5);
```

`flow_analysis.Extractor` 原本会读取 per-firmware profile 的 `return_sources`，
但默认的 `statement_taint.analyze()` 只认全局 `RETURN_SOURCES`，忽略了 profile 的
`return_sources`。因此即使 profile 声明 `sobj_get_string` 也抓不到 source。

## 通用修复

- `mango/analysis/statement_taint.py`：
  - `analyze()` 把 `profile["return_sources"]` 和全局 `RETURN_SOURCES` 合并为本次
    analysis 的集合（不改全局的默认 source catalog）
  - `_source_of(..., return_sources=...)` 与 `_apply_assignment(...)` 接收并使用
    这个集合
  - inline source（sink 参数里直接调用 getter）也使用同一集合
- 新增 D-Link 数据 profile（非 engine 默认）：
  `data/dlink-dir816l-api-profile.json`
  - `return_sources: ["sobj_get_string"]`
  - 说明：`parse_uri` 填充全局 SOBJ 对象，`sobj_get_string` 返回请求内容
  - 没有把 sobj_get_string 写入 engine 的全局 source catalog
- 新增两个合成测试：
  - profile 的 `return_sources` 能产生 source→strcpy 链
  - profile source 不泄漏到下一次 analysis
- 全量测试：**378 passed, 2 skipped**

## 2.06 实际效果

`authenticationcgi_main`（0x40c0f0）修复后：

- 之前：review，13 条 unresolved-source，keep0，queue0
- 之后：**keep，keep4，review11，demoted4，dynamic_queue1**
- endpoints 已映射 1 个
- keep 链都是 `sobj_get_string -> strcpy`：
  - `v43` ← string
  - `v44` ← v5
  - `v40` / `v40+32` 另外两条

`scandir_main`（0x413fac）重跑仍为 review 8，没有 keep —— 它的 source
不是 `sobj_get_string`，还没修。

## 回归

- AC15 truth35：重跑 35/35，**33 keep**，与修复前完全一致
- AC20 truth19：重跑 19/19，**11 keep / 1 review / 5 demoted / 2 filtered**，
  与修复前完全一致
- AC18 profile 没有 `return_sources` 条目（0），因此本身不在该改动影响面内；
  没有重跑 333
- 需要说明：在 `statement_taint` 里启用 profile return_sources 后，AC15/AC20
  的 63 条 profile sources 才开始参与它们此前已生效的规则语境；本次重跑确认
  没有改变既有判定
