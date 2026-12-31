# 固件批量静态分析（待人工核验）

## 优先核验

尚无候选生成风险分数；运行或刷新候选分析后会显示排序。

- 运行状态：ready
- 目标：D:\chatgpt\cross-fw\dlink-dir825\rootfs\sbin\httpd
- 分析方向：cmdi
- 任务：批量检查危险符号引用，逐项追踪输入、传播、校验与可达性，保留证据缺口
- 候选收集完成：True
- 候选 39 项，已处理 0 项，待处理 39 项，未完成/错误 0 项。
- 已完成处理 0 项，预算耗尽 0 项。
- 静态结论：支持风险 0，存在反证 0，证据不足 0。
- 未提取出可分析数据流链：0 项（不代表安全或漏洞）。
- 调查优先级：高 0，中 0，低 0，未评估 39（优先级不等于漏洞结论）。
- 工具查询总数：25 / 256
- 候选按调用者函数去重，同一函数内的多个危险符号引用合并保留。
- 人工核验：待完成；动态验证：未执行。

## 候选清单（按调查优先级排序）

| 排名 | 编号 | 函数 | 优先级 | 危险符号引用 | 执行状态 | 静态结论 | 详细报告 |
|---:|---|---|---|---|---|---|---|
| 1 | C0035 | checkServiceAlivebyName @ 0x40eda0 | unassessed | popen | pending | 待检查 | 未分析 |
| 2 | C0025 | display_ifconfig_info @ 0x428398 | unassessed | system | pending | 待检查 | 未分析 |
| 3 | C0038 | do_ajax_action @ 0x45dc70 | unassessed | popen | pending | 待检查 | 未分析 |
| 4 | C0001 | do_customer_00_cgi @ 0x407678 | unassessed | system | pending | 待检查 | 未分析 |
| 5 | C0030 | do_pure_action @ 0x442198 | unassessed | system | pending | 待检查 | 未分析 |
| 6 | C0029 | do_restart_cgi @ 0x43301c | unassessed | system | pending | 待检查 | 未分析 |
| 7 | C0026 | get_5g_stalist @ 0x429908 | unassessed | system | pending | 待检查 | 未分析 |
| 8 | C0027 | get_stalist @ 0x42a0f4 | unassessed | system | pending | 待检查 | 未分析 |
| 9 | C0039 | httpd_main @ 0x40db10 | unassessed |  | pending | 待检查 | 未分析 |
| 10 | C0002 | rc_action @ 0x40ee98 | unassessed | system | pending | 待检查 | 未分析 |
| 11 | C0024 | return_internet_connect_type @ 0x422568 | unassessed | system | pending | 待检查 | 未分析 |
| 12 | C0023 | return_ipv6_client_list_table @ 0x41ae5c | unassessed | system | pending | 待检查 | 未分析 |
| 13 | C0037 | return_ipv6_get_ula @ 0x420bac | unassessed | popen | pending | 待检查 | 未分析 |
| 14 | C0036 | return_ipv6_routing_table @ 0x41b1bc | unassessed | popen | pending | 待检查 | 未分析 |
| 15 | C0028 | send_pure_response @ 0x432ec8 | unassessed | system | pending | 待检查 | 未分析 |
| 16 | C0034 | sub_40AE8C @ 0x40ae8c | unassessed | popen | pending | 待检查 | 未分析 |
| 17 | C0032 | sub_4106D4 @ 0x4106d4 | unassessed | system | pending | 待检查 | 未分析 |
| 18 | C0003 | sub_410C4C @ 0x410c4c | unassessed | system | pending | 待检查 | 未分析 |
| 19 | C0004 | sub_410D08 @ 0x410d08 | unassessed | system | pending | 待检查 | 未分析 |
| 20 | C0005 | sub_410FCC @ 0x410fcc | unassessed | system | pending | 待检查 | 未分析 |
| 21 | C0006 | sub_4111D0 @ 0x4111d0 | unassessed | system | pending | 待检查 | 未分析 |
| 22 | C0033 | sub_41185C @ 0x41185c | unassessed | system | pending | 待检查 | 未分析 |
| 23 | C0007 | sub_411CA4 @ 0x411ca4 | unassessed | system | pending | 待检查 | 未分析 |
| 24 | C0008 | sub_4122B4 @ 0x4122b4 | unassessed | system | pending | 待检查 | 未分析 |
| 25 | C0009 | sub_4125EC @ 0x4125ec | unassessed | system | pending | 待检查 | 未分析 |
| 26 | C0010 | sub_4126E0 @ 0x4126e0 | unassessed | system | pending | 待检查 | 未分析 |
| 27 | C0011 | sub_413190 @ 0x413190 | unassessed | system | pending | 待检查 | 未分析 |
| 28 | C0012 | sub_4133AC @ 0x4133ac | unassessed | system | pending | 待检查 | 未分析 |
| 29 | C0013 | sub_413530 @ 0x413530 | unassessed | system | pending | 待检查 | 未分析 |
| 30 | C0014 | sub_413574 @ 0x413574 | unassessed | system | pending | 待检查 | 未分析 |
| 31 | C0015 | sub_4135B8 @ 0x4135b8 | unassessed | system | pending | 待检查 | 未分析 |
| 32 | C0016 | sub_4136AC @ 0x4136ac | unassessed | system | pending | 待检查 | 未分析 |
| 33 | C0017 | sub_413C60 @ 0x413c60 | unassessed | system | pending | 待检查 | 未分析 |
| 34 | C0018 | sub_4143E8 @ 0x4143e8 | unassessed | system | pending | 待检查 | 未分析 |
| 35 | C0019 | sub_414AD0 @ 0x414ad0 | unassessed | system | pending | 待检查 | 未分析 |
| 36 | C0020 | sub_4154E8 @ 0x4154e8 | unassessed | system | pending | 待检查 | 未分析 |
| 37 | C0021 | sub_415660 @ 0x415660 | unassessed | system | pending | 待检查 | 未分析 |
| 38 | C0022 | sub_417EA8 @ 0x417ea8 | unassessed | system | pending | 待检查 | 未分析 |
| 39 | C0031 | sub_45CD70 @ 0x45cd70 | unassessed | system | pending | 待检查 | 未分析 |

## 网页接口线索

“已映射”表示有登记证据能指向处理函数；“待确认”表示只找到字符串引用或比较线索，尚未证明实际处理函数。
本次没有提取到网页接口线索；可能是该 ELF 不提供网页服务，或接口由未覆盖的分发表实现。

## 覆盖边界

- 仅覆盖所配置的危险符号及 IDA 可解析到的引用，不保证全程序覆盖
- 引用不等于调用，更不等于漏洞；每条结论均需人工核验

## 收集说明

- doSystemCmd 未解析，不能据此断言不存在相关行为。
- doSystem 未解析，不能据此断言不存在相关行为。
- CsteSystem 未解析，不能据此断言不存在相关行为。
- twsystem 未解析，不能据此断言不存在相关行为。
- execve 未解析，不能据此断言不存在相关行为。
- execv 未解析，不能据此断言不存在相关行为。
- execl 未解析，不能据此断言不存在相关行为。
- execlp 未解析，不能据此断言不存在相关行为。
- execle 未解析，不能据此断言不存在相关行为。
- execvp 未解析，不能据此断言不存在相关行为。
- execveat 未解析，不能据此断言不存在相关行为。
- _exec_cmd 未解析，不能据此断言不存在相关行为。
- exec_cmd 未解析，不能据此断言不存在相关行为。
- 另有 2 个短点前缀函数引用疑似导入跳板，未进入业务候选；详情保存在 discovery.filtered_references。这是启发式过滤，不是安全结论。
- 另按命名入口（*_main）补充 1 个候选；这些函数没有直接危险符号引用，但可能是间接到达 sink 的 handler。


## 离线 CVE 名称核对

- 可能命中：0；未命中：15。
- 详情：[Markdown 报告](cve-verification.md)；[JSON 报告](cve-verification.json)。
- 名称匹配仅用于新颖性线索；不表示该 CVE 影响本固件。未命中不表示漏洞是新的。
