# `CVE-2026-10126` (`formQoS` / `selSSID`) 映射核对

日期：2026-12-31
目标：Edimax BR-6478AC V2 1.23，`/bin/webs` SHA-256 `8dccd5230765576d34a3b79fcf2d5955e732892a78b3e016c4f4ca79c3a09958`

## 1. NVD 描述

NVD 条目 `CVE-2026-10126` 描述（BR-6478AC 1.23）：

- 函数：`formQoS`
- 文件/端点：`/goform/formQoS`
- 参数：`selSSID`
- 影响：buffer overflow

## 2. V2 1.23 二进制/伪代码核对

### 2.1 `selSSID` 字符串

在 `/bin/webs` 中搜索 `selSSID`，仅出现 **1 次**：

- 文件偏移 `0xbc5bc`，VA `0x4bc5bc`（`.rodata`）
- 该字符串属于 site-survey 处理：`formWlSiteSurvey` / `formiNICSiteSurvey` 的伪代码/动态流量均使用 `selSSID` 参数

### 2.2 `formQoS` 的 `websGetVar` 调用

`runs/edimax-full-static-20261220/candidates/4a0108/report.json` 的 `formQoS` 地址为 `0x4a0108`；其完整伪代码共有 **45 个 `websGetVar` 调用**。字符串参数与数值参数解析结果：

- 字符串参数（节选）：`EZQos_Mode`, `addQos`, `editQos`, `configWan`, `configNum`, `nettype`, `isEnabled`, `enabled1`, `ruleName`, `bwidthVal`, `bwidthType`, `downUpType`, `downVal`, `downType`, `portValue`, `sourType`, `sourMac`, `trafType`, `protocol`, `diffSevType`, `sourStIp`, `delSelQos`, `delAllQos`, `moveUpQos`, `moveDownQos`, `showQos`, `maxdown`, `maxup`, `iqsetupclose`, `submitUrl`, `isApply`
- 数值地址参数解析：
  - `5023396` (`0x4ca6a4`) → `sourPort`
  - `5023408` (`0x4ca6b0`) → `destPort`
  - `5023444` (`0x4ca6d4`) → `sourEdIp`
  - `5023456` (`0x4ca6e0`) → `destStIp`
  - `5023468` (`0x4ca6ec`) → `destEdIp`

其中 **没有 `selSSID`**。`formQoS` 的伪代码/字符串参数中也没有引用 `selSSID` 的路径。

## 3. 动态结果

- 原始 63-record replay 中，`formQoS`（folder `4a0108`）的静态 dynamic queue 只包含 `enabled1` / `ruleName` 等 QoS 字段；动态为 `dynamic_no_crash`（2 条链），不是 positive。
- 本轮没有在 V2 `formQoS` 中找到可触发 `selSSID` 的参数路径，因此没有把 `CVE-2026-10126` 计入动态确认。
- 该结论不排除 NVD 条目针对的是其他固件版本/其他 handler，或 NVD 描述/函数映射存在误差；仅说明在本轮 V2 1.23 的 `/bin/webs` 上无法按 `formQoS` + `selSSID` 复现。

## 4. 结论

- `CVE-2026-10126` 在本轮 V2 1.23 语料中保持 **unverified / NVD mapping mismatch**；
- 与 V2 1.23 实际一致的 site-survey 溢出是 `CVE-2026-12806`（`formWlSiteSurvey`）及其同类 `formiNICSiteSurvey`（关联 `CVE-2026-9442`），两者均已有动态 crash 证据；
- 若后续取得与 NVD 条目对应的其他固件版本，应重新核对 `formQoS` 的 `selSSID` 路径。
