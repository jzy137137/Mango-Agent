# API 驱动固件分析试跑报告

- CVE：`CVE-2026-152164`
- 目标 ELF：`D:\chatgpt\mango-agent\runs\m60-120-rootfs\usr\bin\httpd`
- SHA-256：`a9062879a448dc756ca6319ef6f1432e0b41c83dd693fce4ef369c1f1ad69f9d`
- 总体结论：**dynamic_marker_confirmed**

## 阶段结果

| 阶段 | 结果 | 说明 |
|---|---|---|
| unpack | completed | rootfs=D:\chatgpt\mango-agent\runs\m60-120-rootfs |
| binary | completed | a9062879a448dc756ca6319ef6f1432e0b41c83dd693fce4ef369c1f1ad69f9d |
| static_scan | completed | 候选 278；Lua sink 0 |
| cve_mapping | completed | sub_34C90 / /flupl/restore ['filename', 'module', 'uid'] |
| study | completed | unresolved / chains=2 / model_requests=5 |
| probe | completed | multipart / /flupl/restore / body=197B |
| adapter | accepted | auto |
| dynamic | completed | 3/3 trigger cases created markers; control healthy |

## 动态验证证据

- 动态判定：**dynamic_marker_confirmed**
- 依据：3/3 trigger cases created markers; control healthy
- 结果文件：[dynamic/results.json](dynamic/results.json)
- 判定摘要：[dynamic/summary.json](dynamic/summary.json)
- 控制用例：control_ok=True
- 拒绝统计：schema_rejected=0；auth_rejected=0；unknown_action=0
  - `trigger-1`：dynamic_confirmed；response_bytes=78；schema_rejected=False；auth_rejected=False；unknown_action=False；health_after_error=；crash_log=False
  - `trigger-2`：dynamic_confirmed；response_bytes=78；schema_rejected=False；auth_rejected=False；unknown_action=False；health_after_error=；crash_log=False
  - `trigger-3`：dynamic_confirmed；response_bytes=78；schema_rejected=False；auth_rejected=False；unknown_action=False；health_after_error=；crash_log=False

## 产物

- [job.json](job.json)
- [multi-scan.json](multi-scan.json)
- [cve-mapping.json](cve-mapping.json)
- [cve-map-request.json](cve-map-request.json)
- [cve-map-response.json](cve-map-response.json)
- [probe.json](probe.json)
- [probe-request.json](probe-request.json)
- [probe-response.json](probe-response.json)
- [adapter-discovery/accepted-adapter.json](adapter-discovery/accepted-adapter.json)
- [adapter-discovery/result.json](adapter-discovery/result.json)
- [dynamic-cases.json](dynamic-cases.json)
- [result.json](result.json)

## 边界与人工介入

- 模型的 CVE 映射、probe 和 Study 候选假设都不是漏洞结论；动态判定来自工具证据。
- 静态阶段依赖正在运行的 IDA GUI + MCP 插件；当前 pilot 未自动启动/修复 IDA 数据库。
- 动态阶段使用 accepted runtime adapter；可使用 --adapter 或 adapter-discovery 自动发现。
- 动态结果是 runtime-assisted qemu rootfs 证据，不等同于物理真机复验。
- 本 pilot 的 CVE 映射、probe 生成和 Study 模型请求记录在对应 request/response 文件中。
