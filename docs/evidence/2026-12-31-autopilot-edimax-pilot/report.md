# API 驱动固件分析试跑报告

- CVE：`CVE-2026-12806`
- 目标 ELF：`D:\chatgpt\mango-agent\runs\autopilot-edimax-auto-v4\rootfs\bin\webs`
- SHA-256：`8dccd5230765576d34a3b79fcf2d5955e732892a78b3e016c4f4ca79c3a09958`
- 总体结论：**dynamic_crash_confirmed**

## 阶段结果

| 阶段 | 结果 | 说明 |
|---|---|---|
| unpack | completed | rootfs=D:\chatgpt\mango-agent\runs\autopilot-edimax-auto-v4\rootfs |
| binary | completed | 8dccd5230765576d34a3b79fcf2d5955e732892a78b3e016c4f4ca79c3a09958 |
| static_scan | completed | 候选 141 |
| cve_mapping | completed | formWlSiteSurvey / /goform/formWlSiteSurvey ['selSSID'] |
| study | completed | keep / chains=10 / model_requests=5 |
| probe | completed | /goform/formWlSiteSurvey / long_a / body=2073B |
| adapter | accepted | auto |
| dynamic | completed | 3/3 trigger cases crashed; control healthy |

## 动态验证证据

- 动态判定：**dynamic_crash_confirmed**
- 依据：3/3 trigger cases crashed; control healthy
- 结果文件：[dynamic/results.json](dynamic/results.json)
- 判定摘要：[dynamic/summary.json](dynamic/summary.json)
  - `trigger-1`：dynamic_crash；response_bytes=0；health_after_error=ConnectionRefusedError: [Errno 111] Connection refused；crash_log=True
  - `trigger-2`：dynamic_crash；response_bytes=0；health_after_error=ConnectionRefusedError: [Errno 111] Connection refused；crash_log=True
  - `trigger-3`：dynamic_crash；response_bytes=0；health_after_error=ConnectionRefusedError: [Errno 111] Connection refused；crash_log=True

## 产物

- [job.json](job.json)
- [multi-scan.json](multi-scan.json)
- [cve-mapping.json](cve-mapping.json)
- [cve-map-request.json](cve-map-request.json) / [cve-map-response.json](cve-map-response.json)
- [probe.json](probe.json)
- [probe-request.json](probe-request.json) / [probe-response.json](probe-response.json)
- [result.json](result.json)

## 边界与人工介入

- 模型的 CVE 映射、probe 和 Study 候选假设都不是漏洞结论；动态判定来自工具证据。
- 静态阶段依赖正在运行的 IDA GUI + MCP 插件；当前 pilot 未自动启动/修复 IDA 数据库。
- 动态阶段使用已提供的 accepted runtime adapter 和 VM sudo 密码；这不是 runtime 自动发现。
- 动态结果是 runtime-assisted qemu rootfs 证据，不等同于物理真机复验。
- 本 pilot 的 CVE 映射、probe 生成和 Study 模型请求记录在对应 request/response 文件中。
