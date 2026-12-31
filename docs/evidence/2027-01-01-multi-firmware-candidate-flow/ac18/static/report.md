# 固件批量静态分析（待人工核验）

## 优先核验

尚无候选生成风险分数；运行或刷新候选分析后会显示排序。

- 运行状态：ready
- 目标：D:\chatgpt\mango-agent\runs\tenda-ac18-host\rootfs\bin\httpd
- 分析方向：overflow
- 任务：批量检查危险符号引用，逐项追踪输入、传播、校验与可达性，保留证据缺口
- 候选收集完成：True
- 候选 294 项，已处理 0 项，待处理 294 项，未完成/错误 0 项。
- 已完成处理 0 项，预算耗尽 0 项。
- 静态结论：支持风险 0，存在反证 0，证据不足 0。
- 未提取出可分析数据流链：0 项（不代表安全或漏洞）。
- 调查优先级：高 0，中 0，低 0，未评估 294（优先级不等于漏洞结论）。
- 工具查询总数：30 / 256
- 候选按调用者函数去重，同一函数内的多个危险符号引用合并保留。
- 人工核验：待完成；动态验证：未执行。

## 候选清单（按调查优先级排序）

| 排名 | 编号 | 函数 | 优先级 | 危险符号引用 | 执行状态 | 静态结论 | 详细报告 |
|---:|---|---|---|---|---|---|---|
| 1 | C0052 | GetParentControlInfo @ 0x835ec | unassessed | strcpy, sprintf | pending | 待检查 | 未分析 |
| 2 | C0035 | GetProduct @ 0x67690 | unassessed | strcpy | pending | 待检查 | 未分析 |
| 3 | C0009 | R7WebsSecurityHandler @ 0x2f240 | unassessed | strcpy, sprintf | pending | 待检查 | 未分析 |
| 4 | C0125 | TendaTelnet @ 0x4f6c4 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 5 | C0217 | addWifiMacFilter @ 0x955ec | unassessed | sprintf | pending | 待检查 | 未分析 |
| 6 | C0061 | add_white_node @ 0x8c7d8 | unassessed | strcpy | pending | 待检查 | 未分析 |
| 7 | C0120 | aspGetifnlist @ 0x44e3c | unassessed | sprintf | pending | 待检查 | 未分析 |
| 8 | C0206 | aspTendaGetDhcpClients @ 0x88ba8 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 9 | C0024 | aspTendaGetStatus @ 0x46928 | unassessed | strcpy, sprintf, sscanf | pending | 待检查 | 未分析 |
| 10 | C0118 | aspmGetIPRate @ 0x44210 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 11 | C0275 | cmpPolicyFile @ 0x393cc | unassessed | sscanf | pending | 待检查 | 未分析 |
| 12 | C0201 | delParentControlOneInfo @ 0x86a18 | unassessed | sprintf, sscanf | pending | 待检查 | 未分析 |
| 13 | C0218 | delWifiMacFilter @ 0x95a24 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 14 | C0269 | formAddMacfilterRule @ 0xc3548 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 15 | C0027 | formAdvGetLanIp @ 0x5425c | unassessed | strcpy | pending | 待检查 | 未分析 |
| 16 | C0210 | formBulletinSet @ 0x8e940 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 17 | C0253 | formDLNAserver @ 0xb1fdc | unassessed | sprintf | pending | 待检查 | 未分析 |
| 18 | C0270 | formDelMacfilterRule @ 0xc4be8 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 19 | C0252 | formExpandDlnaFile @ 0xb1984 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 20 | C0082 | formGetAllWanInfo @ 0x56584 | unassessed | strcat, sprintf | pending | 待检查 | 未分析 |
| 21 | C0247 | formGetDdosDefenceList @ 0xabfb8 | unassessed | sprintf, sscanf | pending | 待检查 | 未分析 |
| 22 | C0141 | formGetDeviceDetail @ 0x60324 | unassessed | sprintf, sscanf | pending | 待检查 | 未分析 |
| 23 | C0248 | formGetFirewallCfg @ 0xad170 | unassessed | sprintf, sscanf | pending | 待检查 | 未分析 |
| 24 | C0030 | formGetOnlineList @ 0x5ee18 | unassessed | strcpy, sprintf | pending | 待检查 | 未分析 |
| 25 | C0262 | formGetPPTPClient @ 0xba118 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 26 | C0078 | formGetPPTPServer @ 0xb8578 | unassessed | strcpy, sprintf, sscanf | pending | 待检查 | 未分析 |
| 27 | C0032 | formGetParentCtrlList @ 0x63bd8 | unassessed | strcpy, sprintf | pending | 待检查 | 未分析 |
| 28 | C0028 | formGetPortStatus @ 0x56a74 | unassessed | strcpy, sprintf | pending | 待检查 | 未分析 |
| 29 | C0031 | formGetQosBand @ 0x62c1c | unassessed | strcpy, sprintf, sscanf | pending | 待检查 | 未分析 |
| 30 | C0255 | formGetRebootTimer @ 0xb29c4 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 31 | C0180 | formGetRouteStatic @ 0x78aa0 | unassessed | sprintf, sscanf | pending | 待检查 | 未分析 |
| 32 | C0083 | formGetRouterStatus @ 0x5d688 | unassessed | strcat, sprintf | pending | 待检查 | 未分析 |
| 33 | C0086 | formGetSchedLed @ 0x8e4b4 | unassessed | strcat | pending | 待检查 | 未分析 |
| 34 | C0129 | formGetSysInfo @ 0x55878 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 35 | C0177 | formGetSysToolDDNS @ 0x77c84 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 36 | C0029 | formGetSystemStatus @ 0x57f84 | unassessed | strcpy, sprintf | pending | 待检查 | 未分析 |
| 37 | C0235 | formGetUsbCfg @ 0xa67a4 | unassessed | sprintf, sscanf | pending | 待检查 | 未分析 |
| 38 | C0173 | formGetVirtualSer @ 0x76b6c | unassessed | sprintf, sscanf | pending | 待检查 | 未分析 |
| 39 | C0263 | formGetVpnStatus @ 0xbb164 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 40 | C0147 | formGetWanConnectStatus @ 0x661e8 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 41 | C0132 | formGetWanStatistic @ 0x562a4 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 42 | C0130 | formGetWanStatus @ 0x55ea4 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 43 | C0190 | formSetAutoQosInfo @ 0x80160 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 44 | C0119 | formSetCfm @ 0x448a4 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 45 | C0143 | formSetClientState @ 0x611d4 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 46 | C0142 | formSetDeviceName @ 0x6100c | unassessed | sprintf | pending | 待检查 | 未分析 |
| 47 | C0073 | formSetFirewallCfg @ 0xac4d0 | unassessed | strcpy, sprintf, sscanf | pending | 待检查 | 未分析 |
| 48 | C0250 | formSetIptv @ 0xb032c | unassessed | sprintf | pending | 待检查 | 未分析 |
| 49 | C0261 | formSetPPTPClient @ 0xb9988 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 50 | C0259 | formSetPPTPServer @ 0xb713c | unassessed | sprintf, sscanf | pending | 待检查 | 未分析 |
| 51 | C0077 | formSetPPTPUserList @ 0xb77c4 | unassessed | strcpy, strcat, sprintf, sscanf | pending | 待检查 | 未分析 |
| 52 | C0203 | formSetParentControlEnable @ 0x87564 | unassessed | sprintf, sscanf | pending | 待检查 | 未分析 |
| 53 | C0145 | formSetQosBand @ 0x6291c | unassessed | sprintf | pending | 待检查 | 未分析 |
| 54 | C0254 | formSetRebootTimer @ 0xb2584 | unassessed | sprintf, sscanf | pending | 待检查 | 未分析 |
| 55 | C0168 | formSetSafeWanWebMan @ 0x74f60 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 56 | C0144 | formSetSpeedWan @ 0x61544 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 57 | C0175 | formSetSysToolDDNS @ 0x772b4 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 58 | C0204 | formSetUpnp @ 0x87b30 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 59 | C0172 | formSetVirtualSer @ 0x76a4c | unassessed | sprintf | pending | 待检查 | 未分析 |
| 60 | C0227 | formSetWifiWps @ 0x9c0e8 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 61 | C0228 | formStartWifiWps @ 0x9c2bc | unassessed | sprintf | pending | 待检查 | 未分析 |
| 62 | C0124 | formTendaModelStatus @ 0x4eed0 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 63 | C0065 | formWifiApScan @ 0x92f60 | unassessed | strcpy | pending | 待检查 | 未分析 |
| 64 | C0064 | formWifiBasicSet @ 0x911b4 | unassessed | strcpy, sprintf | pending | 待检查 | 未分析 |
| 65 | C0233 | formWifiBeamformingSet @ 0xa4ee8 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 66 | C0222 | formWifiDhcpGuestLists @ 0x991dc | unassessed | sprintf | pending | 待检查 | 未分析 |
| 67 | C0223 | formWifiDhcpGuestSet @ 0x99674 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 68 | C0087 | formWifiMacFilterGet @ 0x95e5c | unassessed | strcat, sprintf | pending | 待检查 | 未分析 |
| 69 | C0219 | formWifiMacFilterSet @ 0x963f4 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 70 | C0214 | formWifiMultiSsid @ 0x8f4f8 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 71 | C0221 | formWifiPowerSet @ 0x98070 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 72 | C0220 | formWifiRadioSet @ 0x971fc | unassessed | sprintf | pending | 待检查 | 未分析 |
| 73 | C0225 | formWifiWpsOOB @ 0x9b798 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 74 | C0224 | formWifiWpsStart @ 0x9a42c | unassessed | sprintf | pending | 待检查 | 未分析 |
| 75 | C0149 | form_fast_setting_internet_set @ 0x66814 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 76 | C0148 | form_fast_setting_pppoe_set @ 0x6664c | unassessed | sprintf | pending | 待检查 | 未分析 |
| 77 | C0034 | form_fast_setting_wifi_set @ 0x66d78 | unassessed | strcpy, sprintf, sscanf | pending | 待检查 | 未分析 |
| 78 | C0260 | formgetPptpOnlineClient @ 0xb945c | unassessed | sprintf, sscanf | pending | 待检查 | 未分析 |
| 79 | C0140 | formsetNotUpgrade @ 0x5d4dc | unassessed | sprintf | pending | 待检查 | 未分析 |
| 80 | C0181 | fromAddressNat @ 0x79dbc | unassessed | sprintf | pending | 待检查 | 未分析 |
| 81 | C0128 | fromAdvSetLanip @ 0x53014 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 82 | C0166 | fromAdvSetMacMtuWan @ 0x744f4 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 83 | C0056 | fromDhcpListClient @ 0x88950 | unassessed | strcpy, sprintf | pending | 待检查 | 未分析 |
| 84 | C0205 | fromDhcpSetSer @ 0x87f2c | unassessed | sprintf | pending | 待检查 | 未分析 |
| 85 | C0057 | fromGetIpMacBind @ 0x89ce8 | unassessed | strcpy, sprintf, sscanf | pending | 待检查 | 未分析 |
| 86 | C0060 | fromGetSysTime @ 0x8bdac | unassessed | strcpy, sprintf | pending | 待检查 | 未分析 |
| 87 | C0230 | fromGetWifiGusetBasic @ 0x9ffbc | unassessed | sprintf | pending | 待检查 | 未分析 |
| 88 | C0070 | fromGetWirelessRepeat @ 0xa3228 | unassessed | strcpy, sprintf | pending | 待检查 | 未分析 |
| 89 | C0232 | fromGetWrlStatus @ 0xa4328 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 90 | C0174 | fromNatStaticSetting @ 0x76f7c | unassessed | sprintf | pending | 待检查 | 未分析 |
| 91 | C0058 | fromSetIpMacBind @ 0x8ac68 | unassessed | strcpy, sprintf, sscanf | pending | 待检查 | 未分析 |
| 92 | C0179 | fromSetRouteStatic @ 0x78784 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 93 | C0059 | fromSetSysTime @ 0x8b820 | unassessed | strcpy, sprintf, sscanf | pending | 待检查 | 未分析 |
| 94 | C0229 | fromSetWifiGusetBasic @ 0x9f840 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 95 | C0069 | fromSetWirelessRepeat @ 0xa1258 | unassessed | strcpy, sprintf | pending | 待检查 | 未分析 |
| 96 | C0131 | fromSysStatusHandle @ 0x560d0 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 97 | C0207 | fromSysToolTime @ 0x8b34c | unassessed | sprintf | pending | 待检查 | 未分析 |
| 98 | C0127 | fromWizardHandle @ 0x5025c | unassessed | sprintf | pending | 待检查 | 未分析 |
| 99 | C0231 | fromsetApModeCfg @ 0xa0cac | unassessed | sprintf | pending | 待检查 | 未分析 |
| 100 | C0164 | getAdvanceStatus @ 0x727e0 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 101 | C0251 | getDLNAserverCfg @ 0xb0e70 | unassessed | sprintf, sscanf | pending | 待检查 | 未分析 |
| 102 | C0281 | getDnsCheck @ 0x8c418 | unassessed | sscanf | pending | 待检查 | 未分析 |
| 103 | C0287 | getEachIP @ 0xb3b7c | unassessed | sscanf | pending | 待检查 | 未分析 |
| 104 | C0288 | getIPType @ 0xb3c94 | unassessed | sscanf | pending | 待检查 | 未分析 |
| 105 | C0200 | getParentControlAllInfo @ 0x86530 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 106 | C0085 | getSchedWifi @ 0x8d754 | unassessed | strcat, sprintf | pending | 待检查 | 未分析 |
| 107 | C0088 | getSmartPowerManagement @ 0xb2eac | unassessed | strcat | pending | 待检查 | 未分析 |
| 108 | C0075 | initIpAddrInfo @ 0xb45d0 | unassessed | strcpy | pending | 待检查 | 未分析 |
| 109 | C0215 | initWifiMacFilter @ 0x94dcc | unassessed | sprintf, sscanf | pending | 待检查 | 未分析 |
| 110 | C0169 | mDMZSetCfg @ 0x755a4 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 111 | C0117 | mNatGetStatic @ 0x43d18 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 112 | C0054 | saveParentControlInfo @ 0x856d4 | unassessed | strcpy, sprintf, sscanf | pending | 待检查 | 未分析 |
| 113 | C0212 | send_wifi_msg_handle @ 0x8f300 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 114 | C0062 | setSchedWifi @ 0x8d1cc | unassessed | strcpy, sprintf, sscanf | pending | 待检查 | 未分析 |
| 115 | C0256 | setSmartPowerManagement @ 0xb3770 | unassessed | sprintf, sscanf | pending | 待检查 | 未分析 |
| 116 | C0001 | sub_109B4 @ 0x109b4 | unassessed | strcpy | pending | 待检查 | 未分析 |
| 117 | C0002 | sub_11F38 @ 0x11f38 | unassessed | strcpy, strcat | pending | 待检查 | 未分析 |
| 118 | C0003 | sub_16540 @ 0x16540 | unassessed | strcpy | pending | 待检查 | 未分析 |
| 119 | C0004 | sub_272A4 @ 0x272a4 | unassessed | strcpy | pending | 待检查 | 未分析 |
| 120 | C0005 | sub_29E00 @ 0x29e00 | unassessed | strcpy | pending | 待检查 | 未分析 |
| 121 | C0089 | sub_2A6F0 @ 0x2a6f0 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 122 | C0006 | sub_2D6A0 @ 0x2d6a0 | unassessed | strcpy, sprintf | pending | 待检查 | 未分析 |
| 123 | C0007 | sub_2E420 @ 0x2e420 | unassessed | strcpy | pending | 待检查 | 未分析 |
| 124 | C0008 | sub_2E9EC @ 0x2e9ec | unassessed | strcpy | pending | 待检查 | 未分析 |
| 125 | C0090 | sub_2EFA4 @ 0x2efa4 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 126 | C0274 | sub_30CA0 @ 0x30ca0 | unassessed | sscanf | pending | 待检查 | 未分析 |
| 127 | C0091 | sub_31410 @ 0x31410 | unassessed | sprintf, sscanf | pending | 待检查 | 未分析 |
| 128 | C0010 | sub_316B0 @ 0x316b0 | unassessed | strcpy, sprintf | pending | 待检查 | 未分析 |
| 129 | C0011 | sub_31DA0 @ 0x31da0 | unassessed | strcpy, sprintf, sscanf | pending | 待检查 | 未分析 |
| 130 | C0092 | sub_32004 @ 0x32004 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 131 | C0093 | sub_326B8 @ 0x326b8 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 132 | C0012 | sub_330F8 @ 0x330f8 | unassessed | strcpy | pending | 待检查 | 未分析 |
| 133 | C0013 | sub_336A0 @ 0x336a0 | unassessed | strcpy, sprintf | pending | 待检查 | 未分析 |
| 134 | C0094 | sub_33C6C @ 0x33c6c | unassessed | sprintf | pending | 待检查 | 未分析 |
| 135 | C0095 | sub_34954 @ 0x34954 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 136 | C0014 | sub_34A18 @ 0x34a18 | unassessed | strcpy, sprintf | pending | 待检查 | 未分析 |
| 137 | C0096 | sub_35064 @ 0x35064 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 138 | C0097 | sub_36194 @ 0x36194 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 139 | C0098 | sub_36468 @ 0x36468 | unassessed | sprintf, sscanf | pending | 待检查 | 未分析 |
| 140 | C0099 | sub_368CC @ 0x368cc | unassessed | sprintf | pending | 待检查 | 未分析 |
| 141 | C0100 | sub_36B3C @ 0x36b3c | unassessed | sprintf | pending | 待检查 | 未分析 |
| 142 | C0015 | sub_36C74 @ 0x36c74 | unassessed | strcpy | pending | 待检查 | 未分析 |
| 143 | C0016 | sub_377B4 @ 0x377b4 | unassessed | strcpy | pending | 待检查 | 未分析 |
| 144 | C0101 | sub_378D8 @ 0x378d8 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 145 | C0102 | sub_37C7C @ 0x37c7c | unassessed | sprintf | pending | 待检查 | 未分析 |
| 146 | C0103 | sub_38BB0 @ 0x38bb0 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 147 | C0017 | sub_38D30 @ 0x38d30 | unassessed | strcpy, sprintf | pending | 待检查 | 未分析 |
| 148 | C0018 | sub_38EE4 @ 0x38ee4 | unassessed | strcpy, sprintf | pending | 待检查 | 未分析 |
| 149 | C0019 | sub_39030 @ 0x39030 | unassessed | strcpy, sscanf | pending | 待检查 | 未分析 |
| 150 | C0104 | sub_391CC @ 0x391cc | unassessed | sprintf | pending | 待检查 | 未分析 |
| 151 | C0105 | sub_39704 @ 0x39704 | unassessed | sprintf, sscanf | pending | 待检查 | 未分析 |
| 152 | C0106 | sub_3B560 @ 0x3b560 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 153 | C0107 | sub_3B908 @ 0x3b908 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 154 | C0108 | sub_3BCB0 @ 0x3bcb0 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 155 | C0109 | sub_3C630 @ 0x3c630 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 156 | C0110 | sub_3C9F8 @ 0x3c9f8 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 157 | C0020 | sub_3D358 @ 0x3d358 | unassessed | strcpy, sscanf | pending | 待检查 | 未分析 |
| 158 | C0111 | sub_3D778 @ 0x3d778 | unassessed | sprintf, sscanf | pending | 待检查 | 未分析 |
| 159 | C0112 | sub_3DF34 @ 0x3df34 | unassessed | sprintf, sscanf | pending | 待检查 | 未分析 |
| 160 | C0113 | sub_3E00C @ 0x3e00c | unassessed | sprintf | pending | 待检查 | 未分析 |
| 161 | C0114 | sub_3E18C @ 0x3e18c | unassessed | sprintf | pending | 待检查 | 未分析 |
| 162 | C0021 | sub_3E61C @ 0x3e61c | unassessed | strcpy, sprintf | pending | 待检查 | 未分析 |
| 163 | C0115 | sub_3F2D0 @ 0x3f2d0 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 164 | C0276 | sub_3F648 @ 0x3f648 | unassessed | sscanf | pending | 待检查 | 未分析 |
| 165 | C0116 | sub_3FC00 @ 0x3fc00 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 166 | C0022 | sub_4064C @ 0x4064c | unassessed | strcpy | pending | 待检查 | 未分析 |
| 167 | C0023 | sub_40D54 @ 0x40d54 | unassessed | strcpy | pending | 待检查 | 未分析 |
| 168 | C0121 | sub_4E0D8 @ 0x4e0d8 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 169 | C0122 | sub_4E264 @ 0x4e264 | unassessed | sprintf, sscanf | pending | 待检查 | 未分析 |
| 170 | C0025 | sub_4E940 @ 0x4e940 | unassessed | strcpy, sprintf | pending | 待检查 | 未分析 |
| 171 | C0123 | sub_4EAF0 @ 0x4eaf0 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 172 | C0126 | sub_4F810 @ 0x4f810 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 173 | C0026 | sub_52D10 @ 0x52d10 | unassessed | strcpy, strcat, sprintf | pending | 待检查 | 未分析 |
| 174 | C0133 | sub_5AA18 @ 0x5aa18 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 175 | C0134 | sub_5ABD0 @ 0x5abd0 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 176 | C0135 | sub_5B000 @ 0x5b000 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 177 | C0136 | sub_5B6FC @ 0x5b6fc | unassessed | sprintf | pending | 待检查 | 未分析 |
| 178 | C0137 | sub_5BE34 @ 0x5be34 | unassessed | sprintf, sscanf | pending | 待检查 | 未分析 |
| 179 | C0138 | sub_5C7F8 @ 0x5c7f8 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 180 | C0139 | sub_5CEB8 @ 0x5ceb8 | unassessed | sprintf, sscanf | pending | 待检查 | 未分析 |
| 181 | C0277 | sub_5D2F0 @ 0x5d2f0 | unassessed | sscanf | pending | 待检查 | 未分析 |
| 182 | C0033 | sub_64C54 @ 0x64c54 | unassessed | strcpy | pending | 待检查 | 未分析 |
| 183 | C0146 | sub_6541C @ 0x6541c | unassessed | sprintf | pending | 待检查 | 未分析 |
| 184 | C0036 | sub_67B40 @ 0x67b40 | unassessed | strcpy | pending | 待检查 | 未分析 |
| 185 | C0150 | sub_67E90 @ 0x67e90 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 186 | C0151 | sub_682E8 @ 0x682e8 | unassessed | sprintf, sscanf | pending | 待检查 | 未分析 |
| 187 | C0037 | sub_68FBC @ 0x68fbc | unassessed | strcpy, sprintf | pending | 待检查 | 未分析 |
| 188 | C0038 | sub_692F4 @ 0x692f4 | unassessed | strcpy, sprintf | pending | 待检查 | 未分析 |
| 189 | C0152 | sub_6986C @ 0x6986c | unassessed | sprintf, sscanf | pending | 待检查 | 未分析 |
| 190 | C0039 | sub_69E14 @ 0x69e14 | unassessed | strcpy | pending | 待检查 | 未分析 |
| 191 | C0040 | sub_6A230 @ 0x6a230 | unassessed | strcpy | pending | 待检查 | 未分析 |
| 192 | C0153 | sub_6A2C0 @ 0x6a2c0 | unassessed | sprintf, sscanf | pending | 待检查 | 未分析 |
| 193 | C0041 | sub_6A5BC @ 0x6a5bc | unassessed | strcpy, sprintf | pending | 待检查 | 未分析 |
| 194 | C0154 | sub_6AA68 @ 0x6aa68 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 195 | C0155 | sub_6CD74 @ 0x6cd74 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 196 | C0156 | sub_6D300 @ 0x6d300 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 197 | C0157 | sub_6D3B4 @ 0x6d3b4 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 198 | C0158 | sub_6D6B0 @ 0x6d6b0 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 199 | C0159 | sub_6DA44 @ 0x6da44 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 200 | C0160 | sub_6F1E0 @ 0x6f1e0 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 201 | C0161 | sub_6F930 @ 0x6f930 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 202 | C0162 | sub_6FC48 @ 0x6fc48 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 203 | C0163 | sub_706A8 @ 0x706a8 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 204 | C0042 | sub_70DA8 @ 0x70da8 | unassessed | strcpy | pending | 待检查 | 未分析 |
| 205 | C0043 | sub_70FD4 @ 0x70fd4 | unassessed | strcpy, sprintf | pending | 待检查 | 未分析 |
| 206 | C0044 | sub_7343C @ 0x7343c | unassessed | strcpy, sprintf | pending | 待检查 | 未分析 |
| 207 | C0165 | sub_73E0C @ 0x73e0c | unassessed | sprintf | pending | 待检查 | 未分析 |
| 208 | C0167 | sub_746C8 @ 0x746c8 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 209 | C0170 | sub_75AC8 @ 0x75ac8 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 210 | C0045 | sub_75D20 @ 0x75d20 | unassessed | strcpy, strcat | pending | 待检查 | 未分析 |
| 211 | C0171 | sub_76510 @ 0x76510 | unassessed | sprintf, sscanf | pending | 待检查 | 未分析 |
| 212 | C0176 | sub_77AC0 @ 0x77ac0 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 213 | C0178 | sub_781E8 @ 0x781e8 | unassessed | sprintf, sscanf | pending | 待检查 | 未分析 |
| 214 | C0046 | sub_788A4 @ 0x788a4 | unassessed | strcpy | pending | 待检查 | 未分析 |
| 215 | C0047 | sub_7B73C @ 0x7b73c | unassessed | strcpy | pending | 待检查 | 未分析 |
| 216 | C0182 | sub_7CDD8 @ 0x7cdd8 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 217 | C0183 | sub_7CEB4 @ 0x7ceb4 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 218 | C0184 | sub_7CFFC @ 0x7cffc | unassessed | sprintf, sscanf | pending | 待检查 | 未分析 |
| 219 | C0185 | sub_7D2DC @ 0x7d2dc | unassessed | sprintf, sscanf | pending | 待检查 | 未分析 |
| 220 | C0186 | sub_7D650 @ 0x7d650 | unassessed | sprintf, sscanf | pending | 待检查 | 未分析 |
| 221 | C0187 | sub_7D994 @ 0x7d994 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 222 | C0188 | sub_7DACC @ 0x7dacc | unassessed | sprintf | pending | 待检查 | 未分析 |
| 223 | C0048 | sub_7DB78 @ 0x7db78 | unassessed | strcpy, sscanf | pending | 待检查 | 未分析 |
| 224 | C0084 | sub_7EA98 @ 0x7ea98 | unassessed | strcat, sprintf | pending | 待检查 | 未分析 |
| 225 | C0189 | sub_7F36C @ 0x7f36c | unassessed | sprintf, sscanf | pending | 待检查 | 未分析 |
| 226 | C0278 | sub_80B5C @ 0x80b5c | unassessed | sscanf | pending | 待检查 | 未分析 |
| 227 | C0191 | sub_80D78 @ 0x80d78 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 228 | C0049 | sub_81300 @ 0x81300 | unassessed | strcpy | pending | 待检查 | 未分析 |
| 229 | C0279 | sub_81CB8 @ 0x81cb8 | unassessed | sscanf | pending | 待检查 | 未分析 |
| 230 | C0192 | sub_81F2C @ 0x81f2c | unassessed | sprintf | pending | 待检查 | 未分析 |
| 231 | C0050 | sub_82394 @ 0x82394 | unassessed | strcpy | pending | 待检查 | 未分析 |
| 232 | C0193 | sub_82534 @ 0x82534 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 233 | C0051 | sub_83010 @ 0x83010 | unassessed | strcpy, sscanf | pending | 待检查 | 未分析 |
| 234 | C0194 | sub_83964 @ 0x83964 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 235 | C0280 | sub_83C44 @ 0x83c44 | unassessed | sscanf | pending | 待检查 | 未分析 |
| 236 | C0053 | sub_83E0C @ 0x83e0c | unassessed | strcpy, sprintf | pending | 待检查 | 未分析 |
| 237 | C0195 | sub_84768 @ 0x84768 | unassessed | sprintf, sscanf | pending | 待检查 | 未分析 |
| 238 | C0196 | sub_84AC8 @ 0x84ac8 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 239 | C0197 | sub_84DF4 @ 0x84df4 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 240 | C0198 | sub_85208 @ 0x85208 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 241 | C0199 | sub_85318 @ 0x85318 | unassessed | sprintf, sscanf | pending | 待检查 | 未分析 |
| 242 | C0055 | sub_86080 @ 0x86080 | unassessed | strcpy, sscanf | pending | 待检查 | 未分析 |
| 243 | C0202 | sub_86EC4 @ 0x86ec4 | unassessed | sprintf, sscanf | pending | 待检查 | 未分析 |
| 244 | C0208 | sub_8CC9C @ 0x8cc9c | unassessed | sprintf | pending | 待检查 | 未分析 |
| 245 | C0209 | sub_8CF74 @ 0x8cf74 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 246 | C0211 | sub_8F08C @ 0x8f08c | unassessed | sprintf | pending | 待检查 | 未分析 |
| 247 | C0213 | sub_8F3CC @ 0x8f3cc | unassessed | sprintf | pending | 待检查 | 未分析 |
| 248 | C0063 | sub_90CB0 @ 0x90cb0 | unassessed | strcpy | pending | 待检查 | 未分析 |
| 249 | C0216 | sub_952A0 @ 0x952a0 | unassessed | sprintf, sscanf | pending | 待检查 | 未分析 |
| 250 | C0066 | sub_9A90C @ 0x9a90c | unassessed | strcpy, sprintf | pending | 待检查 | 未分析 |
| 251 | C0226 | sub_9BAA0 @ 0x9baa0 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 252 | C0067 | sub_9D0B0 @ 0x9d0b0 | unassessed | strcpy, sprintf | pending | 待检查 | 未分析 |
| 253 | C0068 | sub_9D6E0 @ 0x9d6e0 | unassessed | strcpy | pending | 待检查 | 未分析 |
| 254 | C0282 | sub_9E9D0 @ 0x9e9d0 | unassessed | sscanf | pending | 待检查 | 未分析 |
| 255 | C0283 | sub_9EE30 @ 0x9ee30 | unassessed | sscanf | pending | 待检查 | 未分析 |
| 256 | C0234 | sub_A6064 @ 0xa6064 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 257 | C0071 | sub_A61F8 @ 0xa61f8 | unassessed | strcpy | pending | 待检查 | 未分析 |
| 258 | C0236 | sub_A6DB8 @ 0xa6db8 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 259 | C0284 | sub_A7710 @ 0xa7710 | unassessed | sscanf | pending | 待检查 | 未分析 |
| 260 | C0237 | sub_A7CDC @ 0xa7cdc | unassessed | sprintf, sscanf | pending | 待检查 | 未分析 |
| 261 | C0238 | sub_A86FC @ 0xa86fc | unassessed | sprintf, sscanf | pending | 待检查 | 未分析 |
| 262 | C0239 | sub_A9420 @ 0xa9420 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 263 | C0240 | sub_A9950 @ 0xa9950 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 264 | C0072 | sub_A9E68 @ 0xa9e68 | unassessed | strcpy | pending | 待检查 | 未分析 |
| 265 | C0285 | sub_AA084 @ 0xaa084 | unassessed | sscanf | pending | 待检查 | 未分析 |
| 266 | C0241 | sub_AA730 @ 0xaa730 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 267 | C0242 | sub_AAAB4 @ 0xaaab4 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 268 | C0243 | sub_AAD30 @ 0xaad30 | unassessed | sprintf, sscanf | pending | 待检查 | 未分析 |
| 269 | C0286 | sub_AB0F4 @ 0xab0f4 | unassessed | sscanf | pending | 待检查 | 未分析 |
| 270 | C0244 | sub_AB5D0 @ 0xab5d0 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 271 | C0245 | sub_AB8C8 @ 0xab8c8 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 272 | C0246 | sub_ABB4C @ 0xabb4c | unassessed | sprintf | pending | 待检查 | 未分析 |
| 273 | C0249 | sub_AF77C @ 0xaf77c | unassessed | sprintf | pending | 待检查 | 未分析 |
| 274 | C0074 | sub_B4128 @ 0xb4128 | unassessed | strcpy | pending | 待检查 | 未分析 |
| 275 | C0289 | sub_B6D18 @ 0xb6d18 | unassessed | sscanf | pending | 待检查 | 未分析 |
| 276 | C0290 | sub_B6DC0 @ 0xb6dc0 | unassessed | sscanf | pending | 待检查 | 未分析 |
| 277 | C0257 | sub_B6EB4 @ 0xb6eb4 | unassessed | sprintf, sscanf | pending | 待检查 | 未分析 |
| 278 | C0258 | sub_B7094 @ 0xb7094 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 279 | C0264 | sub_BB7E8 @ 0xbb7e8 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 280 | C0265 | sub_BBD80 @ 0xbbd80 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 281 | C0266 | sub_BC0C8 @ 0xbc0c8 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 282 | C0267 | sub_BC880 @ 0xbc880 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 283 | C0079 | sub_BD1CC @ 0xbd1cc | unassessed | strcpy | pending | 待检查 | 未分析 |
| 284 | C0080 | sub_BE4CC @ 0xbe4cc | unassessed | strcpy | pending | 待检查 | 未分析 |
| 285 | C0291 | sub_BECB4 @ 0xbecb4 | unassessed | sscanf | pending | 待检查 | 未分析 |
| 286 | C0081 | sub_C2318 @ 0xc2318 | unassessed | strcpy | pending | 待检查 | 未分析 |
| 287 | C0268 | sub_C25B8 @ 0xc25b8 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 288 | C0292 | sub_C28F8 @ 0xc28f8 | unassessed | sscanf | pending | 待检查 | 未分析 |
| 289 | C0293 | sub_C5524 @ 0xc5524 | unassessed | sscanf | pending | 待检查 | 未分析 |
| 290 | C0271 | sub_C6BB0 @ 0xc6bb0 | unassessed | sprintf | pending | 待检查 | 未分析 |
| 291 | C0272 | sub_C7018 @ 0xc7018 | unassessed | sprintf, sscanf | pending | 待检查 | 未分析 |
| 292 | C0294 | sub_C74DC @ 0xc74dc | unassessed | sscanf | pending | 待检查 | 未分析 |
| 293 | C0273 | sub_C8ADC @ 0xc8adc | unassessed | sprintf | pending | 待检查 | 未分析 |
| 294 | C0076 | wan_lan_same_deal @ 0xb64d8 | unassessed | strcpy, sprintf, sscanf | pending | 待检查 | 未分析 |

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


## 离线 CVE 名称核对

- 可能命中：52；未命中：63。
- 详情：[Markdown 报告](cve-verification.md)；[JSON 报告](cve-verification.json)。
- 名称匹配仅用于新颖性线索；不表示该 CVE 影响本固件。未命中不表示漏洞是新的。
