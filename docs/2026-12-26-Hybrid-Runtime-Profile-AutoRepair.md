# Runtime profile + AutoRepairLoop：Tenda 与 Edimax 自动 accepted

日期：2026-12-26。

## 新增

- `mango/dynamic/runtime_profiles.py`: 根据 rootfs 特征检测 Tenda/Edimax runtime profile
  - Tenda：`bin/cfmd` + `etc_ro/init.d/rcS` → nvram shim + clean nvram + cfmd + br0 + host 192.168.0.1 + cookie
  - Edimax：`bin/webs` + `etc.tmp/init.d/rcS` → etc.tmp copy + mtdblock host assets + /bin/webs
- runtime_profiles 进入 briefing → StagedDiscoveryAgent → AdapterComposer payload / repair prompt。
- 修复 rollback 端口残留：除 killpg 外，扫描 `/proc/<pid>/root` 指向该 rootfs 的进程并杀
  （busybox httpd 会 setsid/double-fork 脱离原 process group）。

## AutoRepairLoop 结果（固定 acceptance: http_status 200）

| 目标 | status | rounds | DeepSeek calls | tokens |
|---|---:|---:|---:|---:|
| Tenda AC18 | accepted | 4 | 3 | 15810 |
| Edimax BR-6478AC V2 | accepted | 2 | 1 | 4896 |

Tenda：从 adapter1 出发，runtime_profiles 引导其生成 shim/nvram/cfmd/br0/cookie 流程。
Edimax：round1 busybox httpd 403（rollback 后正确清理端口）→ round2 模型转 Boa `/bin/webs` + mtdblock → 200。

证据：`docs/evidence/2026-12-26-runtime-profile-auto-accepted/`。
