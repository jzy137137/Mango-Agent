# DeepSeek Analyst Harness v2 实验（AC68U，未 accepted）

日期：2026-12-26。目标：给 DeepSeek API 更完整的 Analyst Harness（工具、通用调试 playbook、
状态/预算），不提供 AC68U 专项 hints，争取自动发现 runtime 前置并 accepted。

## 实现

`runs/deepseek_analyst_ac68u.py`（v2，基于上一版 AutoProbe）：
- 30 calls / 300k tokens 预算；
- system prompt 加通用 debug playbook：先复现，看 stderr 缺哪个路径就补，daemon 不监听就 strace，
  wait_port 可传 timeout（默认10s），HTTP 入口可以试 /login.cgi 等，cert 失败就生成；
- 去掉3-shell硬拦截（改仅提醒），记录 attempt 号；
- 不使用 AC68U 专门 hints（初始 adapter 为 adapter1b，rootfs fresh）。

## 结果：20 calls / 305,377 tokens，未 accepted

- 前10轮做了文件的探索/复制 qemu/直接跑 gencert.sh、strace/看 nvram
- **没有一次 submit_adapter**
- 第11–19轮**连续9次重复完全相同的 ls 命令**（模型退化循环）
- 第20轮命中 300k token 上限结束

对比 v1：v1 18 calls/211,397 tokens，至少提交了2次 adapter，到了 wait_port 10s timeout；
v2 反而出现重复命令退化。

## 结论

- 只加 playbook/预算还不够；需要 loop 控制：
  - 重复 tool 调用检测/不重复执行
  - 结构化 state/hypothesis 强制输出
  - 无进度回合时强制 submit 或切换策略
  - 必要时的 context 压缩和模型温度调整
- 目前 DeepSeek API 工具循环仍未自动完成 AC68U；确定性 RuntimeProbeAgent hint 仍是唯一已接受路径。
