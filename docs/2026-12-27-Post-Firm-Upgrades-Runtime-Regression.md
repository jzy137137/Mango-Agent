# 最新代码 6 系列 runtime regression（diagnostic 升级后）

日期：2026-12-27。

在加入 structured context / blockers / request oracle / schema-aware coverage /
repair knowledge / analyst roles 之后，重跑 6 系列 fresh rootfs + compact12000：

| target | calls | tokens |
|---|---:|---:|
| AC68U | 2 | 6,032 |
| DIR-825 | 5 | 14,637 |
| DIR-816L | 2 | 5,651 |
| Tenda AC18 | 4 | 12,220 |
| Edimax | 5 | 15,946 |
| DIR-615 | 4 | 12,484 |

6/6 accepted，无 runtime 回归。证据：`docs/evidence/2026-12-27-post-firm-upgrades-runtime-regression/`。
