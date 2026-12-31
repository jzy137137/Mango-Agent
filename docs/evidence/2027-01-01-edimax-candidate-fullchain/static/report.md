# 固件批量静态分析（待人工核验）

## 优先核验

尚无候选生成风险分数；运行或刷新候选分析后会显示排序。

- 运行状态：ready
- 目标：D:\chatgpt\cross-fw\edimax\rootfs\bin\webs
- 分析方向：overflow
- 任务：批量检查危险符号引用，逐项追踪输入、传播、校验与可达性，保留证据缺口
- 候选收集完成：True
- 候选 119 项，已处理 0 项，待处理 119 项，未完成/错误 0 项。
- 已完成处理 0 项，预算耗尽 0 项。
- 静态结论：支持风险 0，存在反证 0，证据不足 0。
- 未提取出可分析数据流链：0 项（不代表安全或漏洞）。
- 调查优先级：高 0，中 0，低 0，未评估 119（优先级不等于漏洞结论）。
- 工具查询总数：17 / 256
- 候选按调用者函数去重，同一函数内的多个危险符号引用合并保留。
- 人工核验：待完成；动态验证：未执行。

## 候选清单（按调查优先级排序）

| 排名 | 编号 | 函数 | 优先级 | 危险符号引用 | 执行状态 | 静态结论 | 详细报告 |
|---:|---|---|---|---|---|---|---|
| 1 | C0051 | ACPCList @ 0x4aa4b8 | unassessed | strcpy, strcat | pending | 待检查 | 未分析 |
| 2 | C0008 | CharFilter0 @ 0x434650 | unassessed | strcpy | pending | 待检查 | 未分析 |
| 3 | C0009 | CharFilter2 @ 0x4348b4 | unassessed | strcpy | pending | 待检查 | 未分析 |
| 4 | C0010 | CharFilter3 @ 0x4349c4 | unassessed | strcpy | pending | 待检查 | 未分析 |
| 5 | C0011 | CharFilter4 @ 0x434a88 | unassessed | strcpy | pending | 待检查 | 未分析 |
| 6 | C0012 | CharFilter5 @ 0x434b4c | unassessed | strcpy | pending | 待检查 | 未分析 |
| 7 | C0013 | CharFilter6 @ 0x434c5c | unassessed | strcpy | pending | 待检查 | 未分析 |
| 8 | C0110 | DMZList @ 0x4a9fa8 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 9 | C0058 | QosShow @ 0x4a2fb4 | unassessed | strcat, sprintf | pending | 待检查 | 未分析 |
| 10 | C0109 | StcRoutList @ 0x4a9c1c | unassessed | sprintf | pending | 待检查 | 未分析 |
| 11 | C0034 | USBFolderSelect @ 0x48b23c | unassessed | strcpy | pending | 待检查 | 未分析 |
| 12 | C0041 | WIRESchList @ 0x49b438 | unassessed | strcpy | pending | 待检查 | 未分析 |
| 13 | C0118 | apmib_dsconf @ 0x4afd50 | unassessed | sscanf | pending | 待检查 | 未分析 |
| 14 | C0052 | apmib_get @ 0x4adbf8 | unassessed | strcpy | pending | 待检查 | 未分析 |
| 15 | C0119 | apmib_hwconf @ 0x4aff8c | unassessed | sscanf | pending | 待检查 | 未分析 |
| 16 | C0053 | apmib_set @ 0x4ae668 | unassessed | strcpy | pending | 待检查 | 未分析 |
| 17 | C0112 | apmib_updateFlash @ 0x4b16a8 | unassessed | sprintf, sscanf | pending | 待检查 | 未分析 |
| 18 | C0060 | auth_authorize @ 0x405c58 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 19 | C0064 | auth_check_userpass2 @ 0x415518 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 20 | C0026 | dhcpClientList @ 0x468304 | unassessed | strcpy | pending | 待检查 | 未分析 |
| 21 | C0092 | formALGSetup @ 0x481454 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 22 | C0094 | formAPModeSwitch @ 0x481fd4 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 23 | C0099 | formAdvanceSetup @ 0x488400 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 24 | C0080 | formApply @ 0x4728b8 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 25 | C0087 | formAutoFWupgrade @ 0x4793fc | unassessed | sprintf | pending | 待检查 | 未分析 |
| 26 | C0090 | formAutoFWupgradeIE @ 0x47eaec | unassessed | sprintf | pending | 待检查 | 未分析 |
| 27 | C0081 | formConnect @ 0x4730ac | unassessed | sprintf | pending | 待检查 | 未分析 |
| 28 | C0077 | formDDNSSetup @ 0x460338 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 29 | C0028 | formDNSProxyrules @ 0x46d744 | unassessed | strcpy, sprintf | pending | 待检查 | 未分析 |
| 30 | C0046 | formEZQoS @ 0x4a22a8 | unassessed | strcpy, sprintf | pending | 待检查 | 未分析 |
| 31 | C0049 | formFilter @ 0x4a65a4 | unassessed | strcpy, sprintf | pending | 待检查 | 未分析 |
| 32 | C0095 | formFwEnable @ 0x482518 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 33 | C0076 | formHWNATSetup @ 0x45f4a8 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 34 | C0093 | formIgmpEnable @ 0x481b50 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 35 | C0054 | formL2TPSetup @ 0x4617e8 | unassessed | strcat, sprintf | pending | 待检查 | 未分析 |
| 36 | C0105 | formPOWERSch @ 0x49c168 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 37 | C0055 | formPPPoESetup @ 0x46331c | unassessed | strcat, sprintf | pending | 待检查 | 未分析 |
| 38 | C0056 | formPPTPSetup @ 0x464128 | unassessed | strcat, sprintf | pending | 待检查 | 未分析 |
| 39 | C0048 | formPortFw @ 0x4a4e3c | unassessed | strcpy, sprintf | pending | 待检查 | 未分析 |
| 40 | C0074 | formPreventionSetup @ 0x45e378 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 41 | C0045 | formQoS @ 0x4a0108 | unassessed | strcpy, sprintf | pending | 待检查 | 未分析 |
| 42 | C0098 | formReManagementSetup @ 0x487eb4 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 43 | C0116 | formSaveConfig @ 0x474238 | unassessed | sscanf | pending | 待检查 | 未分析 |
| 44 | C0117 | formSaveConfigSec @ 0x4756a0 | unassessed | sscanf | pending | 待检查 | 未分析 |
| 45 | C0030 | formSaveText @ 0x47aaf0 | unassessed | strcpy, sprintf | pending | 待检查 | 未分析 |
| 46 | C0101 | formStaDrvSetup @ 0x4914e8 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 47 | C0073 | formTcpipSetup @ 0x45c2ac | unassessed | sprintf | pending | 待检查 | 未分析 |
| 48 | C0088 | formTestResult @ 0x47a2b0 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 49 | C0097 | formTimeZoneSetup @ 0x4872f0 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 50 | C0050 | formTriggerPort @ 0x4a8c2c | unassessed | strcpy | pending | 待检查 | 未分析 |
| 51 | C0075 | formUPNPSetup @ 0x45f0d0 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 52 | C0044 | formUSBAccount @ 0x49fbc4 | unassessed | strcpy | pending | 待检查 | 未分析 |
| 53 | C0043 | formUSBFolder @ 0x49f3f4 | unassessed | strcpy | pending | 待检查 | 未分析 |
| 54 | C0103 | formUSBdevice @ 0x497a8c | unassessed | sprintf | pending | 待检查 | 未分析 |
| 55 | C0104 | formUSBmanage @ 0x498828 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 56 | C0082 | formUpload @ 0x475d74 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 57 | C0089 | formUploadIE @ 0x47d384 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 58 | C0107 | formUrlb @ 0x4a5d28 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 59 | C0029 | formVPNuser @ 0x46fc28 | unassessed | strcpy | pending | 待检查 | 未分析 |
| 60 | C0047 | formVirtualSv @ 0x4a3afc | unassessed | strcpy, sprintf | pending | 待检查 | 未分析 |
| 61 | C0040 | formWIRESch @ 0x499a90 | unassessed | strcpy, sprintf | pending | 待检查 | 未分析 |
| 62 | C0057 | formWanTcpipSetup @ 0x465d88 | unassessed | strcat, sprintf | pending | 待检查 | 未分析 |
| 63 | C0038 | formWdsEncrypt @ 0x48e338 | unassessed | strcpy, sprintf | pending | 待检查 | 未分析 |
| 64 | C0033 | formWlAc @ 0x4869b0 | unassessed | strcpy, sprintf | pending | 待检查 | 未分析 |
| 65 | C0102 | formWlEnableSwitch @ 0x497744 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 66 | C0032 | formWlEncrypt @ 0x484158 | unassessed | strcpy | pending | 待检查 | 未分析 |
| 67 | C0035 | formWlSiteSurvey @ 0x48b538 | unassessed | strcpy | pending | 待检查 | 未分析 |
| 68 | C0039 | formWlbasic @ 0x4930d8 | unassessed | strcpy, sprintf | pending | 待检查 | 未分析 |
| 69 | C0091 | formWpsEnable @ 0x480878 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 70 | C0031 | formWpsStart @ 0x480e08 | unassessed | strcpy, sprintf | pending | 待检查 | 未分析 |
| 71 | C0018 | formiNICAc @ 0x44c7dc | unassessed | strcpy, sprintf | pending | 待检查 | 未分析 |
| 72 | C0069 | formiNICAdvanceSetup @ 0x4482f8 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 73 | C0017 | formiNICEncrypt @ 0x44a7ac | unassessed | strcpy | pending | 待检查 | 未分析 |
| 74 | C0021 | formiNICSiteSurvey @ 0x44fd18 | unassessed | strcpy | pending | 待检查 | 未分析 |
| 75 | C0023 | formiNICWdsEncrypt @ 0x451204 | unassessed | strcpy, sprintf | pending | 待检查 | 未分析 |
| 76 | C0072 | formiNICWpsEnable @ 0x450b40 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 77 | C0022 | formiNICWpsStart @ 0x450e18 | unassessed | strcpy, sprintf | pending | 待检查 | 未分析 |
| 78 | C0024 | formiNICbasic @ 0x454028 | unassessed | strcpy, sprintf | pending | 待检查 | 未分析 |
| 79 | C0085 | formrefresh @ 0x477b28 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 80 | C0115 | getDefaultRoute @ 0x433974 | unassessed | sscanf | pending | 待检查 | 未分析 |
| 81 | C0007 | getInAddr @ 0x4335e8 | unassessed | strcpy | pending | 待检查 | 未分析 |
| 82 | C0004 | getIndex @ 0x415dd0 | unassessed | strcpy, sprintf | pending | 待检查 | 未分析 |
| 83 | C0005 | getInfo @ 0x41ca90 | unassessed | strcpy, strcat, sprintf, sscanf | pending | 待检查 | 未分析 |
| 84 | C0066 | getStats @ 0x433b34 | unassessed | sprintf, sscanf | pending | 待检查 | 未分析 |
| 85 | C0006 | getWlSiteSurveyRequest @ 0x4331ec | unassessed | strcpy, sprintf, sscanf | pending | 待检查 | 未分析 |
| 86 | C0001 | get_dir @ 0x409a18 | unassessed | strcpy | pending | 待检查 | 未分析 |
| 87 | C0016 | getiNICIndex @ 0x441d28 | unassessed | strcpy, sprintf | pending | 待检查 | 未分析 |
| 88 | C0015 | getiNICInfo @ 0x434fe0 | unassessed | strcpy, strcat, sprintf | pending | 待检查 | 未分析 |
| 89 | C0062 | init_get2 @ 0x40a9d8 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 90 | C0111 | macFilterList @ 0x4aae98 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 91 | C0061 | main @ 0x4077a0 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 92 | C0114 | modified_since @ 0x412980 | unassessed | sscanf | pending | 待检查 | 未分析 |
| 93 | C0084 | mp @ 0x4775ec | unassessed | sprintf | pending | 待检查 | 未分析 |
| 94 | C0108 | portFwList @ 0x4a9724 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 95 | C0113 | process_logline @ 0x40e718 | unassessed | sscanf | pending | 待检查 | 未分析 |
| 96 | C0078 | saveAndReboot @ 0x46880c | unassessed | sprintf, sscanf | pending | 待检查 | 未分析 |
| 97 | C0063 | send_r_moved_perm @ 0x41051c | unassessed | sprintf | pending | 待检查 | 未分析 |
| 98 | C0027 | setWAN @ 0x46a9dc | unassessed | strcpy, sprintf | pending | 待检查 | 未分析 |
| 99 | C0083 | stainfo @ 0x477314 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 100 | C0065 | sub_433768 @ 0x433768 | unassessed | sprintf, sscanf | pending | 待检查 | 未分析 |
| 101 | C0067 | sub_434780 @ 0x434780 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 102 | C0068 | sub_434D4C @ 0x434d4c | unassessed | sprintf | pending | 待检查 | 未分析 |
| 103 | C0014 | sub_434E40 @ 0x434e40 | unassessed | strcpy | pending | 待检查 | 未分析 |
| 104 | C0070 | sub_44D11C @ 0x44d11c | unassessed | sprintf | pending | 待检查 | 未分析 |
| 105 | C0086 | sub_477D84 @ 0x477d84 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 106 | C0100 | sub_48B97C @ 0x48b97c | unassessed | sprintf | pending | 待检查 | 未分析 |
| 107 | C0059 | triggerPortList @ 0x4ab2fc | unassessed | strcat | pending | 待检查 | 未分析 |
| 108 | C0106 | virtualSvList @ 0x4a4944 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 109 | C0002 | websAspDefine @ 0x414330 | unassessed | strcpy | pending | 待检查 | 未分析 |
| 110 | C0003 | websFormDefine @ 0x414420 | unassessed | strcpy | pending | 待检查 | 未分析 |
| 111 | C0042 | wispSiteSurveyTbl @ 0x49e1e0 | unassessed | strcpy, sscanf | pending | 待检查 | 未分析 |
| 112 | C0025 | wispSiteSurveyTbl5G @ 0x458ec0 | unassessed | strcpy, sprintf, sscanf | pending | 待检查 | 未分析 |
| 113 | C0079 | wiz_5in1_redirect @ 0x46c200 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 114 | C0096 | wlAcList @ 0x486198 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 115 | C0036 | wlSiteSurveyTbl @ 0x48c20c | unassessed | strcpy, sscanf | pending | 待检查 | 未分析 |
| 116 | C0037 | wlSurveyOnlyTbl @ 0x48d328 | unassessed | strcpy, sscanf | pending | 待检查 | 未分析 |
| 117 | C0071 | wliNICAcList @ 0x450328 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 118 | C0019 | wliNICSiteSurveyTbl @ 0x44d8c0 | unassessed | strcpy, sprintf, sscanf | pending | 待检查 | 未分析 |
| 119 | C0020 | wliNICSiteSurveyonlyTbl @ 0x44eb9c | unassessed | strcpy, sprintf, sscanf | pending | 待检查 | 未分析 |

## 网页接口线索

“已映射”表示有登记证据能指向处理函数；“待确认”表示只找到字符串引用或比较线索，尚未证明实际处理函数。
本次没有提取到网页接口线索；可能是该 ELF 不提供网页服务，或接口由未覆盖的分发表实现。

## 覆盖边界

- 仅覆盖所配置的危险符号及 IDA 可解析到的引用，不保证全程序覆盖
- 引用不等于调用，更不等于漏洞；每条结论均需人工核验

## 收集说明

- vsprintf 未解析，不能据此断言不存在相关行为。
- gets 未解析，不能据此断言不存在相关行为。
- 另有 4 个短点前缀函数引用疑似导入跳板，未进入业务候选；详情保存在 discovery.filtered_references。这是启发式过滤，不是安全结论。
