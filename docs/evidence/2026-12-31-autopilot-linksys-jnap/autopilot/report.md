# API 驱动固件分析试跑报告

- CVE：`CVE-2026-155219`
- 目标 ELF：`D:\chatgpt\cross-fw\linksys-mbe7000\rootfs\usr\sbin\jnap`
- SHA-256：`bd5ad83e093004df24ba84e07dc799aea44a75796a73a985f9e915e5bbed862f`
- 总体结论：**dynamic_no_crash**

## 阶段结果

| 阶段 | 结果 | 说明 |
|---|---|---|
| unpack | completed | rootfs=D:\chatgpt\cross-fw\linksys-mbe7000\rootfs |
| binary | completed | bd5ad83e093004df24ba84e07dc799aea44a75796a73a985f9e915e5bbed862f |
| static_scan | completed | 候选 2；Lua sink 22 |
| cve_mapping | completed | stopBlinkingNodeLed / http://linksys.com/jnap/nodes/setup/StopBlinkingNodeLed ['delayTimer'] |
| study | completed | lua_candidate / chains=1 / model_requests=0 |
| probe | completed | jnap / /JNAP/ / body=61B |
| adapter | accepted | auto |
| dynamic | completed | all trigger cases and control stayed healthy; 3/3 JNAP responses were _ErrorInvalidInput (schema rejected); no marker or crash |

## 动态验证证据

- 动态判定：**dynamic_no_crash**
- 依据：all trigger cases and control stayed healthy; 3/3 JNAP responses were _ErrorInvalidInput (schema rejected); no marker or crash
- 结果文件：[dynamic/results.json](dynamic/results.json)
- 判定摘要：[dynamic/summary.json](dynamic/summary.json)
- 控制用例：control_ok=True
- 拒绝统计：schema_rejected=3；auth_rejected=0；unknown_action=0
  - `trigger-1`：dynamic_no_crash；response_bytes=101；schema_rejected=True；auth_rejected=False；unknown_action=False；health_after_error=；crash_log=False
  - `trigger-2`：dynamic_no_crash；response_bytes=101；schema_rejected=True；auth_rejected=False；unknown_action=False；health_after_error=；crash_log=False
  - `trigger-3`：dynamic_no_crash；response_bytes=101；schema_rejected=True；auth_rejected=False；unknown_action=False；health_after_error=；crash_log=False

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
