# AC20 formSetPPTPServer：guard fields + fmt sink category 自动 crash

日期：2026-12-27。

## 从 no_crash 到 crash 的链路

1. 全 page endpoint_pool 找回 `/goform/SetPptpServerCfg`（handler=1），写回 report
2. initial dynamic 两条链 no_crash
3. reachability：handler hit=1；source/sink 函数级（0x478164）hit=1；exact source/sink 未知
4. 反汇编 sub_478164 显示 0x4782e4/0x4782fc 检查两个字符串非空，否则早退到 return
   （只有 startIp 时 early-return，这正是 no_crash 的原因）
5. 发现 coverage-feedback 写死 sink_category == bof；C0002 是 fmt（sprintf）→ 以前完全跳过
6. 新改动：
   - `dynamic_coverage_feedback.run_for_folder(..., sink_categories=("bof",))` 可配置
   - ac20-httpd profile dynamic_defaults 加 sink_categories=[bof,fmt]
   - `auto_loop --sink-categories`
   - `guard_fields.report_field_hints` 从 websGetVar source.arguments 中抽字段
     （startIp/endIp）而不只识别 AC15 sub_2BA8C
7. 重新 auto_loop（不带 --sink-categories，用 profile）：
   - field guard ['endIp', 'startIp'] → pcs=1717 new=6 status=crash
   - chain 2、3 都 crash
   - final status=positive

## 证据

`docs/evidence/2026-12-27-ac20-c0002-guardfields-positive/`
