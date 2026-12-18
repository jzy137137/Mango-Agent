# IDA 全程序 API 线索扫描

`induce_api_profile.py` 是一个在 IDA 内运行的 IDAPython 脚本，借鉴 fwmap 的全程序调用点归纳思路，用于二进制被剥离符号、函数名大量显示为 `sub_...` 时寻找私有 API 线索。

## 怎么运行

1. 在 IDA 中打开目标 ELF，并等待分析完成；需要可用的 Hex-Rays 反编译器。
2. 选择 **File → Script file...**，运行本目录下的 `induce_api_profile.py`。
3. 选择输出位置，例如 `D:\chatgpt\mango-agent\data\slate7pro-api-profile.json`。
4. 在 `config.json` 中把 `flow_api_profile` 指向这个 JSON 文件，然后重新运行 Mango Agent 的 `study` 或批量分析。

脚本遍历 IDB 中的函数，反编译函数并收集调用点。如果某个非 `void` 函数在多处调用时接收了多个不同字符串参数，脚本会把它列为“私有输入函数候选”。如果某个函数直接调用 `system`、`popen` 等已知命令执行函数，则列为“危险函数包装候选”。阈值可在脚本顶部调整。

## 结果怎么理解

- `inferred_sources` 是弱输入源线索，不等于已证明来自 HTTP、CGI 或攻击者输入。
- `sink_wrapper_hints` 只说明函数直接调用已知危险函数。真正的污点链仍要由 Mango 沿参数传播追踪到危险调用。
- 每条扫描线索保留函数地址、调用点、字符串参数和扫描限制信息；反编译失败、间接调用、别名和不可见函数体仍可能漏掉。
- 整个 IDB 扫描是手动在 IDA 中启动的离线步骤；当前 IDA MCP 接口没有执行 IDAPython 脚本的入口。生成 profile 后，Mango 后续运行会自动加载它。
- 该过程只读取伪代码和调用信息，不修改 IDB，也不运行固件。
