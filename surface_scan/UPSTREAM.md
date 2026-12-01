# 来源

https://github.com/hhd-yry/fwmap

固定版本 2c9a17b9708faf3e35bc551bca99d7a9fdb49805。
scan.py 和 elf.py 原样复用，保留 MIT 许可证。
本项目的命令行接入位于 firmware_scan.py。

2026-11-17 用户提供的 fwmap-main.zip 另含较新实现（无 Git 元数据，无法核对提交哈希）。
本项目参考其 fwmap/pages.py 的页面 action/参数提取思路，在
page_endpoint_analysis.py 中独立适配 IDA Agent；未直接复制上游实现。
该静态页面线索只标记为 candidate，不能证明端点分发、访问控制或可达性。
本项目另参考该版本的 `m3flow.py` 源/汇目录和 `agent/extract.py` 多次采样思路，
扩展 IDA 侧的 `flow_analysis.py` API 目录、可配置 JSON profile 与模型事实多数表决。
`ghidra_scripts/InduceSources.java` 的“全程序扫描调用点、按不同字符串参数归纳私有 getter”
思路已独立适配为 `ida_scripts/induce_api_profile.py`；危险函数包装只输出调用者提示，
实际污点仍需追到已知危险调用。Ghidra 专用脚本、上游裁决逻辑和动态执行器没有直接移植。
IDA 扫描脚本用法见 `ida_scripts/README.md`。
