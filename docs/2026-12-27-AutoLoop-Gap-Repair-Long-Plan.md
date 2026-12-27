# AC15/20/18 之外自动闭环缺口修理长计划

日期：2026-12-27。Goal `goal-4f5135dd-a185-4dab-9c01-f575fe5e6ba4`，最多 30 rounds。

## 原则

1. 以旧人工/旧实验确认过的函数级效果为验收真值，不用“看起来修好了”代替真实固件重跑
2. 每次修复必须有 evidence、commit；保留现有 5 个已计分固件的回归
3. 没有函数级 truth 的固件不虚构 recall；harness-assisted 要明确标边界

## 阶段 1：DIR-816L 2.06.B01（优先）

目标：从 3/6（native 3/5）往 5/6（native 5/5）推进，或证明某个仍不可自动

- [x] A1. external service 子 worker SIGSEGV 检测
  - 旧事实：authenticationcgi_main / scandir_main 都是 HTTP 后 httpd 主进程活着、
    worker SIGSEGV（strace wait4：si_status=SIGSEGV / WNOHANG wait4）
  - 设计：ServiceSession(external) 可选 child_signal_monitor，在 listener httpd pid
    上 attach `strace -f -e trace=wait4`，每个请求窗口读增量，识别 SIGSEGV 并返回
    crash 结果/signal；只在 profile 开启，避免影响其它固件
  - 验收：authenticationcgi、scandir 在外部 rcS 服务上出现 dynamic_crash
- [x] A2. authenticationcgi_main endpoint/source/recipe
  - 旧手工：GET `/authentication.cgi?id=admin&password=<1200A>` → HTTP500 + SIGSEGV
  - 当前 report queue source_param 为空、endpoint="(registered handler)"
  - 做 raw_http recipe（match authenticationcgi_main/chain0/strcpy），并保留真实
    endpoint 映射，不假装 generic builder 已覆盖
  - 验收：1200B recipe 在干净 rcS 下同一次 auto_batch 命中
- [x] A3. clean rcS 全量回合（6 reports，ordered）验证
  - 目标：至少 genacgi/soap/ssdp 不回归；scandir/auth 新增命中
  - 新 truth 对照、missing、evidence/commit
  - sub_40F700 仍 harness-assisted：要说明不把它强行算通用 auto_loop 命中

## 阶段 2：M60 1.12.B01

- [x] B1. 把已有 csman/topology/harness 状态前置接进 auto_loop（不是只跑 scenario helper）
- [x] B2. 为旧 scenario 函数（1.12: sub_4B530, sub_8A020, sub_9AF70；sub_72BD0 unreachable）
  建立 endpoint/source/recipe 与可核验函数级 truth
- [x] B3. 重跑并给出 auto_loop recall / missing；不能的明确写出

## 阶段 3：ASUS RT-AC68U / RT-AX86U Pro、Linksys LN1400

- [x] C1. 若 static 候选为空，尝试新的候选发现/truth 来源（不把 review 当 positive）
- [x] C2. LN1400 StopBlinkingNodeLed：查清 JNAP schema/typed input 与真实 command injection
  可达性，或证明当前 HTTP 入口不可达
- [x] C3. 最终逐固件表：旧手工效果 vs 自动闭环是否一致

## 验证命令 / 证据约定

- 全量：`python -X utf8 -m unittest discover -s tests -p "test_*.py"`
- DIR816L：clean reset → rcS 全端口 → `auto_batch`（details: data/service-profiles）
- evidence 统一放 `docs/evidence/<date>-...`，文档含 baseline/result/missing/tool_only/elapsed
- 每条 commit message 写清命中/回归变化

## 完成结论（Round 3）

阶段1 DIR-816L 已 5/6（native 5/5）；阶段2 M60 已 auto_loop 3/3；阶段3 ASUS RT-AC68U/AX86U Pro 与 LN1400 复核为当前无可核验函数 truth（keep0/queue0；LN1400 仅 oracle invalid_input/OK），按约束不计分、不虚构 recall。
