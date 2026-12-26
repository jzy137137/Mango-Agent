# 启动入口发现修复 + Tenda/Edimax 复测（修复后，不再 blind-first）

日期：2026-12-26。前一次 blind test：0/2，两个都在 StagedDiscoveryAgent `no_service_script`。
本轮补齐 startup entry discovery 后，使用同两份清洁 rootfs 重跑。

## 修复内容

1. **Startup candidates 统一扫描**
   - `etc/init.d`、`etc/rc.d`、`etc_ro/init.d`、`etc.tmp/init.d`、`rom/etc/init.d` 以及对应的 rc.d
   - `startup_candidates`: path/name/sources/score/reasons/exists
2. **inittab sysinit 解析**
   - 支持 `::sysinit:/etc/rc.sh` 与 Edimax 的 `:::sysinit:/etc/rc.sh`
   - 用最后两个冒号字段（`parts[-2]` action / `parts[-1]` process）解析
   - 指向不存在文件的路径保留为 exists=false，不参与选择
3. **评分**
   - 名字关键词加分（httpd/http/lighttpd/nginx/uhttpd/goahead/web 等）
   - 非注释脚本内容关键词加分
   - rcS/rc.sh main-init-name 加分
   - `choose_service_script` 取最高分 exists 候选
4. **DirectorySnapshot（复测发现的新 bug）**
   - 之前 `shutil.copytree` 会读 Tenda rootfs 的真实 `/dev/console` 字符设备导致无限阻塞（timeout 300）
   - POSIX 上改为 `cp -a`（保留 device nodes 但只复制元数据），Windows 保持 shutil

## 修复后结果

### StagedDiscoveryAgent

| 目标 | service_script | 结果 |
|---|---|---|
| Tenda AC18 | `etc_ro/init.d/rcS`（score 11） | facts_extracted 33.0s |
| Edimax BR-6478AC V2 | `etc.tmp/init.d/rcS`（score 3） | facts_extracted 20.4s |

Stage1 从 0/2 变成 **2/2**。

### DeepSeek compose

两个都 produced adapter（no acceptance）。为了公平，固定 acceptance 为 `[{"kind":"http_status","status":200}]`（HTTP 服务可达）。
2 calls / 5197 tokens。

### AutoRepairLoop 复测（固定 acceptance）

| 目标 | 结果 | 原因 |
|---|---|---|
| Tenda AC18 | budget_exhausted 3 rounds | 三次都 `step_failed start_httpd_service`；`start_process /bin/httpd` 返回 ok，但 `wait_port 80` 超时；process tail 只有 core_pattern 警告 |
| Edimax BR-6478AC V2 | budget_exhausted 3 rounds | attempt1 start_httpd 成功但 GET / 返回 **403 Forbidden**；attempt2 `bind: Address already in use`；attempt3 改端口 8080 后仍 403 |

修复后 pass rate 仍 **0/2**（按 http_status 200 标准）；但 stage1 已 2/2，Edimax 已到真实 HTTP 服务层。

### 成本

`blindfix_two_online_ledger.json`: **8 calls / 28744 tokens**（含 compose、repair 以及 snapshot 卡死期间的 remote_error 修复调用；上限 6→10 calls，30000 tokens）。

## 下一步（未做）

- Tenda：/bin/httpd 未监听的原因要查（启动参数、配置、依赖、mdev/挂载）；
- Edimax：`-h /` 得到 403，可能应使用 web 根目录（根目录有 web/）；另需修 rollback 后 80 端口未释放（Address already in use）。
