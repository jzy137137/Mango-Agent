# FirmCure 改动后的 6 case 重跑：本轮未完成（环境过载）

日期：2026-12-28。此前 64c3320 的 6 case baseline = 21/22，本轮想验证 FirmCure 改动后不回退。

## 本轮实际结果（未完成）

- dir615c2-303：2/2（16.6s）✅
- r32-110b02：3/3（19.5s）✅
- m60-112b01：3/3（9.0s）✅
- dir816l-206：**RuntimeError: DIR-816L rcS listeners 80/49152 did not appear (rcS rc=None)** ❌ 启动失败，未产出 verdict
- edimax-br6478ac-v2：**timeout 900s，RC=124** ❌（前次同样 case 为 6/6，553.1s）
- m32-111b02：在清 80 后启动，但 job 长时间无输出；随后 SSH banner exchange timeout、ping 通但 SSH 挂起，只能 kill job。

## 判断

- 不是代码断言/单测回归：本轮之前 649 tests pass。
- 但 **6 case 重跑没有完成，不能声称本轮回归通过**。
- VM 在连续 6 case 后又出现 SSH hang/过载；需下一轮先重启 VM、清理残留进程/端口/状态，再重跑 6 case。
- 之前 64c3320 的 21/22 baseline 仍有效；本次仅证明“未复验成功”。

## 当前代码状态

- FirmCure 改动已提交：fccd22b（minimal startup plan）、9030a22（dedup/change tracking）
- 本轮无新的代码改动
