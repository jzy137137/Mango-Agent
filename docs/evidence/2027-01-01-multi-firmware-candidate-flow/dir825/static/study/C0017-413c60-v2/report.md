# 三阶段静态分析

## 优先核验

> **最高优先级：链 0 — medium（45/100）**
> 静态结论：weak。优先级只表示先核查，不等于漏洞确认。
> 路径：get_cgi → sprintf（sub_413C60 @ 0x413c60）
> 理由：存在源到危险操作的传播链；涉及内存写入操作 sprintf；模型未发现有效保护；找到入口到处理函数的注册映射；访问控制仍需单独核验

- 优先级分布：高 0，中 1，低 1，未生成 2。
- 候选链：4；断点：93；端点线索：3
- 复核完成 3 条（其中证据不足 0 条），预算用尽 0 条，执行失败 0 条，未复核 1 条。
- 私有函数线索：0 个输入候选，0 个危险函数包装候选（均为弱线索）
- 工具动作：58；模型请求：8
- 映射与访问条件分别记录，未执行动态验证。


## 固件适配体检

- 端点字符串：68 个；入口过滤：启用
- 入口策略：structured-table（medium）
- 诱导汇（命令执行包装）：77 个
- 来源分布：{'external_direct': 4}；未知占比：0.0
- 结论：正常

## 待复核清单（分诊）

- 原始链 4 条 → 唯一危险点 3 个（压缩 1.33x）
- 按“函数 + sink API”聚合为 2 个复核组；组内可展开到具体语句。
- A 必看 0；B 快看 0；C 低优先 3；D 查漏 0
- 原始链全部保留；分桶只决定人工顺序，不是漏洞结论。
- `no_xrefs` 仅表示 IDA 未见引用，不等于死代码；需端点映射确认。
- `protected` 仅表示有鉴权动作，不证明鉴权实现正确。

| 桶 | 函数 | 危险调用 | 路径数 | 可达性 | 鉴权 | 来源 |
|---|---|---|---:|---|---|---|
| C | `0x413c60` @ 0x413c60 | `sprintf` | 2 | mapped（(registered handler)） | none | get_cgi（external_direct） |
| C | `0x413c60` @ 0x413c60 | `sprintf` | 1 | mapped（(registered handler)） | none | get_cgi（external_direct） |
| C | `0x413c60` @ 0x413c60 | `system` | 1 | mapped（(registered handler)） | none | get_cgi（external_direct） |


## 动态验证队列（按可利用性排序）

函数级 keep 不能直接变成 PoC；下面是最值得先验证的链。

| 链 | 源参数 | 汇 | 参数位 | 优先级 | 理由 |
|---:|---|---|---:|---:|---|
| 3 | wps_sta_enrollee_pin | system | 0 | 7 | command-sink, named-request-parameter |
| 0 | html_response_page | sprintf | 5 | 3 | format-sink, named-request-parameter |

## 链级结论（全部链保留，降级不删除）

函数级结论只是这张表的汇总；每条链都带着自己的结论、理由和缺失证据。

| 链 | 来源 | 汇 | 参数位 | 结论 | 理由 | 缺失证据 |
|---:|---|---|---:|---|---|---|
| 0 | get_cgi | sprintf | 5 | keep | — | destination-capacity-unknown |
| 1 | get_cgi | sprintf | 0 | refuted | rule gate: taint-in-destination | destination-capacity-unknown |
| 2 | get_cgi | sprintf | 5 | keep | — | destination-capacity-unknown |
| 3 | get_cgi | system | 0 | keep | — | no-guard-evidence, call-site-unresolved |
## 人工证据复核

### 链 0

- 现有证据能否确认输入由谁控制？ **证据不足**
- 各处引用是否描述同一个数据值及其后续变化？ **证据不足**
  - 证据 E0001，语句 14
    > cgi = (const char *)get_cgi((int)"html_response_page")
  - 证据 E0001，语句 16
    > v4 = (char *)get_cgi((int)"wps_sta_enrollee_pin")
- 检查约束的是同一个值吗？它会影响后续操作吗？ **模型记录为否**
  - 证据 E0001，语句 14
    > cgi = (const char *)get_cgi((int)"html_response_page")
  - 证据 E0001，语句 15
    > if ( !cgi )
    >                    cgi = ""
  - 证据 E0001，语句 16
    > v4 = (char *)get_cgi((int)"wps_sta_enrollee_pin")
  - 证据 E0001，语句 17
    > if ( !v4 )
    >                    v4 = ""
  - 证据 E0001，语句 24
    > if ( v4 )
    >                    enrollee = (int)v4
- 写入大小与可用容量各有哪条证据？ **证据不足**
  - 证据 E0001，语句 16
    > v4 = (char *)get_cgi((int)"wps_sta_enrollee_pin")
  - 证据 E0001，语句 10
    > // [sp+14h] [-44h]
    >                  int v14[11]
- 代码执行到使用位置需要满足什么条件？ **模型记录为是**
  - 证据 E0001，语句 13
    > // [sp+50h] [-8h] BYREF
    >                
    >                  parse_http_url_request(a1, (int)a2)
  - 证据 E0001，语句 14
    > cgi = (const char *)get_cgi((int)"html_response_page")

### 链 1

- 现有证据能否确认输入由谁控制？ **尚无记录**
- 各处引用是否描述同一个数据值及其后续变化？ **尚无记录**
- 检查约束的是同一个值吗？它会影响后续操作吗？ **尚无记录**
- 写入大小与可用容量各有哪条证据？ **尚无记录**
- 代码执行到使用位置需要满足什么条件？ **尚无记录**

### 链 2

未请求模型复核

未进入每函数 group sink 选择，未调用模型

### 链 3

- 现有证据能否确认输入由谁控制？ **模型记录为是**
  - 证据 E0001，语句 14
    > cgi = (const char *)get_cgi((int)"html_response_page")
  - 证据 E0001，语句 16
    > v4 = (char *)get_cgi((int)"wps_sta_enrollee_pin")
- 各处引用是否描述同一个数据值及其后续变化？ **模型记录为是**
  - 证据 E0001，语句 16
    > v4 = (char *)get_cgi((int)"wps_sta_enrollee_pin")
  - 证据 E0001，语句 24
    > if ( v4 )
    >                    enrollee = (int)v4
  - 证据 E0001，语句 32
    > sprintf(
    >                        (char *)v14,
    >                        "wpatalk ath%d 'configthem pin=%s' 2>&1 > /var/tmp/WSC_ath%d_wpatalk_log &",
    >                        0,
    >                        (const char *)enrollee,
    >                        0)
  - 证据 E0001，语句 34
    > system((const char *)v14)
  - 证据 E0001，语句 36
    > sprintf(
    >                        (char *)v14,
    >                        "wpatalk ath%d 'configthem pin=%s' 2>&1 > /var/tmp/WSC_ath%d_wpatalk_log &",
    >                        v7,
    >                        (const char *)enrollee,
    >                        v7)
  - 证据 E0001，语句 37
    > system((const char *)v14)
- 检查约束的是同一个值吗？它会影响后续操作吗？ **模型记录为否**
  - 证据 E0001，语句 16
    > v4 = (char *)get_cgi((int)"wps_sta_enrollee_pin")
  - 证据 E0001，语句 17
    > if ( !v4 )
    >                    v4 = ""
  - 证据 E0001，语句 24
    > if ( v4 )
    >                    enrollee = (int)v4
  - 证据 E0001，语句 31
    > if ( !strcmp(v5, "1") )
  - 证据 E0001，语句 32
    > sprintf(
    >                        (char *)v14,
    >                        "wpatalk ath%d 'configthem pin=%s' 2>&1 > /var/tmp/WSC_ath%d_wpatalk_log &",
    >                        0,
    >                        (const char *)enrollee,
    >                        0)
  - 证据 E0001，语句 34
    > system((const char *)v14)
  - 证据 E0001，语句 35
    > if ( !strcmp(v6, "1") )
  - 证据 E0001，语句 36
    > sprintf(
    >                        (char *)v14,
    >                        "wpatalk ath%d 'configthem pin=%s' 2>&1 > /var/tmp/WSC_ath%d_wpatalk_log &",
    >                        v7,
    >                        (const char *)enrollee,
    >                        v7)
  - 证据 E0001，语句 37
    > system((const char *)v14)
- 现有证据能说明这次调用的实际用途吗？ **证据不足**
- 代码执行到使用位置需要满足什么条件？ **证据不足**
- 报告记录的证据缺口　control_flow_not_proven

## 链 0｜优先级 medium（45/100）｜结论 weak

- 输入源：get_cgi（external_direct）
- 危险操作：sprintf @ 0x413c60
- 优先级理由：存在源到危险操作的传播链；涉及内存写入操作 sprintf；模型未发现有效保护；找到入口到处理函数的注册映射；访问控制仍需单独核验

```c

```

容量与写入描述（不等同于溢出证明）：

```json
{
  "destination": {
    "name": "unk_10004840"
  }
}
```

判定及缺失证据：

```json
{
  "status": "weak",
  "reason": "candidate exists but evidence is incomplete",
  "facts": {
    "input_controlled": {
      "value": "unknown",
      "citations": [],
      "missing": [
        "缺少 get_cgi 的实现或调用链证据，无法证明其返回值来自外部 HTTP/网络输入",
        "缺少 parse_http_url_request 与 get_cgi 参数之间的数据流证据"
      ]
    },
    "propagation": {
      "value": "unknown",
      "citations": [
        {
          "evidence_id": "E0001",
          "statement": 14,
          "code": "cgi = (const char *)get_cgi((int)\"html_response_page\")"
        },
        {
          "evidence_id": "E0001",
          "statement": 16,
          "code": "v4 = (char *)get_cgi((int)\"wps_sta_enrollee_pin\")"
        }
      ],
      "missing": [
        "缺少 sprintf 调用及其实参位置的证据",
        "缺少 get_cgi 返回值（cgi/v4）传播到 sprintf 的数据流证据",
        "缺少 source 经 a1 传播的证据"
      ]
    },
    "guard_effective": {
      "value": "no",
      "citations": [
        {
          "evidence_id": "E0001",
          "statement": 14,
          "code": "cgi = (const char *)get_cgi((int)\"html_response_page\")"
        },
        {
          "evidence_id": "E0001",
          "statement": 15,
          "code": "if ( !cgi )\n                   cgi = \"\""
        },
        {
          "evidence_id": "E0001",
          "statement": 16,
          "code": "v4 = (char *)get_cgi((int)\"wps_sta_enrollee_pin\")"
        },
        {
          "evidence_id": "E0001",
          "statement": 17,
          "code": "if ( !v4 )\n                   v4 = \"\""
        },
        {
          "evidence_id": "E0001",
          "statement": 24,
          "code": "if ( v4 )\n                   enrollee = (int)v4"
        }
      ],
      "missing": [
        "sprintf 调用点及从 get_cgi 返回值到 sink 参数的完整数据流",
        "除空指针回退外的其余 sink 前检查"
      ]
    },
    "write_exceeds_capacity": {
      "value": "unknown",
      "citations": [
        {
          "evidence_id": "E0001",
          "statement": 16,
          "code": "v4 = (char *)get_cgi((int)\"wps_sta_enrollee_pin\")"
        },
        {
          "evidence_id": "E0001",
          "statement": 10,
          "code": "// [sp+14h] [-44h]\n                 int v14[11]"
        }
      ],
      "missing": [
        "缺少实际 sprintf 调用点及目标缓冲区声明/容量",
        "缺少 sprintf 格式字符串和写入长度上界或输入约束"
      ]
    },
    "reachable": {
      "value": "yes",
      "citations": [
        {
          "evidence_id": "E0001",
          "statement": 13,
          "code": "// [sp+50h] [-8h] BYREF\n               \n                 parse_http_url_request(a1, (int)a2)"
        },
        {
          "evidence_id": "E0001",
          "statement": 14,
          "code": "cgi = (const char *)get_cgi((int)\"html_response_page\")"
        }
      ],
      "missing": []
    }
  },
  "risk": {
    "level": "medium",
    "score": 45,
    "reasons": [
      "存在源到危险操作的传播链",
      "涉及内存写入操作 sprintf",
      "模型未发现有效保护",
      "找到入口到处理函数的注册映射；访问控制仍需单独核验"
    ],
    "meaning": "调查优先级，不代表漏洞已确认"
  },
  "reachability_basis": "model",
  "guard_basis": "model",
  "unresolved": [
    "input_controlled",
    "propagation",
    "write_exceeds_capacity"
  ],
  "blocking_gap_reasons": [],
  "background_gap_reasons": [
    "external_function_skipped"
  ],
  "covered_gap_reasons": [
    "control_flow_not_proven"
  ],
  "extraction_gap_ids": [],
  "manual_verification": "pending",
  "ledger": {
    "candidate": {
      "function": null,
      "address": "0x413c60",
      "source": "get_cgi",
      "sink": "sprintf",
      "path": [
        null,
        null
      ]
    },
    "evidence": [],
    "facts": {
      "input_controlled": {
        "value": "unknown",
        "citations": [],
        "missing": [
          "缺少 get_cgi 的实现或调用链证据，无法证明其返回值来自外部 HTTP/网络输入",
          "缺少 parse_http_url_request 与 get_cgi 参数之间的数据流证据"
        ]
      },
      "propagation": {
        "value": "unknown",
        "citations": [
          {
            "evidence_id": "E0001",
            "statement": 14,
            "code": "cgi = (const char *)get_cgi((int)\"html_response_page\")"
          },
          {
            "evidence_id": "E0001",
            "statement": 16,
            "code": "v4 = (char *)get_cgi((int)\"wps_sta_enrollee_pin\")"
          }
        ],
        "missing": [
          "缺少 sprintf 调用及其实参位置的证据",
          "缺少 get_cgi 返回值（cgi/v4）传播到 sprintf 的数据流证据",
          "缺少 source 经 a1 传播的证据"
        ]
      },
      "guard_effective": {
        "value": "no",
        "citations": [
          {
            "evidence_id": "E0001",
            "statement": 14,
            "code": "cgi = (const char *)get_cgi((int)\"html_response_page\")"
          },
          {
            "evidence_id": "E0001",
            "statement": 15,
            "code": "if ( !cgi )\n                   cgi = \"\""
          },
          {
            "evidence_id": "E0001",
            "statement": 16,
            "code": "v4 = (char *)get_cgi((int)\"wps_sta_enrollee_pin\")"
          },
          {
            "evidence_id": "E0001",
            "statement": 17,
            "code": "if ( !v4 )\n                   v4 = \"\""
          },
          {
            "evidence_id": "E0001",
            "statement": 24,
            "code": "if ( v4 )\n                   enrollee = (int)v4"
          }
        ],
        "missing": [
          "sprintf 调用点及从 get_cgi 返回值到 sink 参数的完整数据流",
          "除空指针回退外的其余 sink 前检查"
        ]
      },
      "write_exceeds_capacity": {
        "value": "unknown",
        "citations": [
          {
            "evidence_id": "E0001",
            "statement": 16,
            "code": "v4 = (char *)get_cgi((int)\"wps_sta_enrollee_pin\")"
          },
          {
            "evidence_id": "E0001",
            "statement": 10,
            "code": "// [sp+14h] [-44h]\n                 int v14[11]"
          }
        ],
        "missing": [
          "缺少实际 sprintf 调用点及目标缓冲区声明/容量",
          "缺少 sprintf 格式字符串和写入长度上界或输入约束"
        ]
      },
      "reachable": {
        "value": "yes",
        "citations": [
          {
            "evidence_id": "E0001",
            "statement": 13,
            "code": "// [sp+50h] [-8h] BYREF\n               \n                 parse_http_url_request(a1, (int)a2)"
          },
          {
            "evidence_id": "E0001",
            "statement": 14,
            "code": "cgi = (const char *)get_cgi((int)\"html_response_page\")"
          }
        ],
        "missing": []
      },
      "_final_status": {
        "value": "weak",
        "citations": [],
        "missing": []
      }
    },
    "missing": [
      "缺少 get_cgi 的实现或调用链证据，无法证明其返回值来自外部 HTTP/网络输入",
      "缺少 parse_http_url_request 与 get_cgi 参数之间的数据流证据",
      "缺少 sprintf 调用及其实参位置的证据",
      "缺少 get_cgi 返回值（cgi/v4）传播到 sprintf 的数据流证据",
      "缺少 source 经 a1 传播的证据",
      "sprintf 调用点及从 get_cgi 返回值到 sink 参数的完整数据流",
      "除空指针回退外的其余 sink 前检查",
      "缺少实际 sprintf 调用点及目标缓冲区声明/容量",
      "缺少 sprintf 格式字符串和写入长度上界或输入约束"
    ],
    "tools": []
  },
  "sop": null,
  "model_consensus": {
    "samples": 1,
    "agreement": 1.0,
    "minimum_agreement": 1.0,
    "rule": "one focused question per fact"
  },
  "execution_status": "completed"
}
```

## 链 1｜优先级 未生成（?/100）｜结论 contradicted

- 输入源：get_cgi（external_direct）
- 危险操作：sprintf @ 0x413c60
- 优先级理由：没有生成评分

```c

```

容量与写入描述（不等同于溢出证明）：

```json
{
  "destination": {
    "name": "unk_10004840"
  }
}
```

判定及缺失证据：

```json
{
  "status": "contradicted",
  "execution_status": "completed",
  "reason": "rule gate: taint-in-destination",
  "manual_verification": "pending"
}
```

## 链 2｜优先级 未生成（?/100）｜结论 not_analyzed

- 输入源：get_cgi（external_direct）
- 危险操作：sprintf @ 0x413c60
- 优先级理由：没有生成评分

```c

```

容量与写入描述（不等同于溢出证明）：

```json
{
  "destination": {
    "name": "unk_10004840"
  }
}
```

判定及缺失证据：

```json
{
  "status": "not_analyzed",
  "execution_status": "not_analyzed",
  "reason": "未进入每函数 group sink 选择，未调用模型",
  "manual_verification": "pending"
}
```

## 链 3｜优先级 low（35/100）｜结论 weak

- 输入源：get_cgi（external_direct）
- 危险操作：system @ 0x413c60
- 优先级理由：存在源到危险操作的传播链；模型未发现有效保护；找到入口到处理函数的注册映射；访问控制仍需单独核验

```c

```

容量与写入描述（不等同于溢出证明）：

```json
null
```

判定及缺失证据：

```json
{
  "status": "weak",
  "reason": "candidate exists but evidence is incomplete",
  "facts": {
    "input_controlled": {
      "value": "yes",
      "citations": [
        {
          "evidence_id": "E0001",
          "statement": 14,
          "code": "cgi = (const char *)get_cgi((int)\"html_response_page\")"
        },
        {
          "evidence_id": "E0001",
          "statement": 16,
          "code": "v4 = (char *)get_cgi((int)\"wps_sta_enrollee_pin\")"
        }
      ],
      "missing": []
    },
    "propagation": {
      "value": "yes",
      "citations": [
        {
          "evidence_id": "E0001",
          "statement": 16,
          "code": "v4 = (char *)get_cgi((int)\"wps_sta_enrollee_pin\")"
        },
        {
          "evidence_id": "E0001",
          "statement": 24,
          "code": "if ( v4 )\n                   enrollee = (int)v4"
        },
        {
          "evidence_id": "E0001",
          "statement": 32,
          "code": "sprintf(\n                       (char *)v14,\n                       \"wpatalk ath%d 'configthem pin=%s' 2>&1 > /var/tmp/WSC_ath%d_wpatalk_log &\",\n                       0,\n                       (const char *)enrollee,\n                       0)"
        },
        {
          "evidence_id": "E0001",
          "statement": 34,
          "code": "system((const char *)v14)"
        },
        {
          "evidence_id": "E0001",
          "statement": 36,
          "code": "sprintf(\n                       (char *)v14,\n                       \"wpatalk ath%d 'configthem pin=%s' 2>&1 > /var/tmp/WSC_ath%d_wpatalk_log &\",\n                       v7,\n                       (const char *)enrollee,\n                       v7)"
        },
        {
          "evidence_id": "E0001",
          "statement": 37,
          "code": "system((const char *)v14)"
        }
      ],
      "missing": []
    },
    "guard_effective": {
      "value": "no",
      "citations": [
        {
          "evidence_id": "E0001",
          "statement": 16,
          "code": "v4 = (char *)get_cgi((int)\"wps_sta_enrollee_pin\")"
        },
        {
          "evidence_id": "E0001",
          "statement": 17,
          "code": "if ( !v4 )\n                   v4 = \"\""
        },
        {
          "evidence_id": "E0001",
          "statement": 24,
          "code": "if ( v4 )\n                   enrollee = (int)v4"
        },
        {
          "evidence_id": "E0001",
          "statement": 31,
          "code": "if ( !strcmp(v5, \"1\") )"
        },
        {
          "evidence_id": "E0001",
          "statement": 32,
          "code": "sprintf(\n                       (char *)v14,\n                       \"wpatalk ath%d 'configthem pin=%s' 2>&1 > /var/tmp/WSC_ath%d_wpatalk_log &\",\n                       0,\n                       (const char *)enrollee,\n                       0)"
        },
        {
          "evidence_id": "E0001",
          "statement": 34,
          "code": "system((const char *)v14)"
        },
        {
          "evidence_id": "E0001",
          "statement": 35,
          "code": "if ( !strcmp(v6, \"1\") )"
        },
        {
          "evidence_id": "E0001",
          "statement": 36,
          "code": "sprintf(\n                       (char *)v14,\n                       \"wpatalk ath%d 'configthem pin=%s' 2>&1 > /var/tmp/WSC_ath%d_wpatalk_log &\",\n                       v7,\n                       (const char *)enrollee,\n                       v7)"
        },
        {
          "evidence_id": "E0001",
          "statement": 37,
          "code": "system((const char *)v14)"
        }
      ],
      "missing": []
    },
    "shell_execution": {
      "value": "unknown",
      "citations": [],
      "missing": [
        "model_budget_exhausted"
      ]
    },
    "reachable": {
      "value": "unknown",
      "citations": [],
      "missing": [
        "model_budget_exhausted"
      ]
    }
  },
  "risk": {
    "level": "low",
    "score": 35,
    "reasons": [
      "存在源到危险操作的传播链",
      "模型未发现有效保护",
      "找到入口到处理函数的注册映射；访问控制仍需单独核验"
    ],
    "meaning": "调查优先级，不代表漏洞已确认"
  },
  "reachability_basis": "unproven",
  "guard_basis": "model",
  "unresolved": [
    "shell_execution",
    "reachable"
  ],
  "blocking_gap_reasons": [
    "control_flow_not_proven"
  ],
  "background_gap_reasons": [],
  "covered_gap_reasons": [],
  "extraction_gap_ids": [
    "G0008",
    "G0010",
    "G0015",
    "G0017",
    "G0019",
    "G0020",
    "G0022",
    "G0024"
  ],
  "manual_verification": "pending",
  "ledger": {
    "candidate": {
      "function": null,
      "address": "0x413c60",
      "source": "get_cgi",
      "sink": "system",
      "path": []
    },
    "evidence": [],
    "facts": {
      "input_controlled": {
        "value": "yes",
        "citations": [
          {
            "evidence_id": "E0001",
            "statement": 14,
            "code": "cgi = (const char *)get_cgi((int)\"html_response_page\")"
          },
          {
            "evidence_id": "E0001",
            "statement": 16,
            "code": "v4 = (char *)get_cgi((int)\"wps_sta_enrollee_pin\")"
          }
        ],
        "missing": []
      },
      "propagation": {
        "value": "yes",
        "citations": [
          {
            "evidence_id": "E0001",
            "statement": 16,
            "code": "v4 = (char *)get_cgi((int)\"wps_sta_enrollee_pin\")"
          },
          {
            "evidence_id": "E0001",
            "statement": 24,
            "code": "if ( v4 )\n                   enrollee = (int)v4"
          },
          {
            "evidence_id": "E0001",
            "statement": 32,
            "code": "sprintf(\n                       (char *)v14,\n                       \"wpatalk ath%d 'configthem pin=%s' 2>&1 > /var/tmp/WSC_ath%d_wpatalk_log &\",\n                       0,\n                       (const char *)enrollee,\n                       0)"
          },
          {
            "evidence_id": "E0001",
            "statement": 34,
            "code": "system((const char *)v14)"
          },
          {
            "evidence_id": "E0001",
            "statement": 36,
            "code": "sprintf(\n                       (char *)v14,\n                       \"wpatalk ath%d 'configthem pin=%s' 2>&1 > /var/tmp/WSC_ath%d_wpatalk_log &\",\n                       v7,\n                       (const char *)enrollee,\n                       v7)"
          },
          {
            "evidence_id": "E0001",
            "statement": 37,
            "code": "system((const char *)v14)"
          }
        ],
        "missing": []
      },
      "guard_effective": {
        "value": "no",
        "citations": [
          {
            "evidence_id": "E0001",
            "statement": 16,
            "code": "v4 = (char *)get_cgi((int)\"wps_sta_enrollee_pin\")"
          },
          {
            "evidence_id": "E0001",
            "statement": 17,
            "code": "if ( !v4 )\n                   v4 = \"\""
          },
          {
            "evidence_id": "E0001",
            "statement": 24,
            "code": "if ( v4 )\n                   enrollee = (int)v4"
          },
          {
            "evidence_id": "E0001",
            "statement": 31,
            "code": "if ( !strcmp(v5, \"1\") )"
          },
          {
            "evidence_id": "E0001",
            "statement": 32,
            "code": "sprintf(\n                       (char *)v14,\n                       \"wpatalk ath%d 'configthem pin=%s' 2>&1 > /var/tmp/WSC_ath%d_wpatalk_log &\",\n                       0,\n                       (const char *)enrollee,\n                       0)"
          },
          {
            "evidence_id": "E0001",
            "statement": 34,
            "code": "system((const char *)v14)"
          },
          {
            "evidence_id": "E0001",
            "statement": 35,
            "code": "if ( !strcmp(v6, \"1\") )"
          },
          {
            "evidence_id": "E0001",
            "statement": 36,
            "code": "sprintf(\n                       (char *)v14,\n                       \"wpatalk ath%d 'configthem pin=%s' 2>&1 > /var/tmp/WSC_ath%d_wpatalk_log &\",\n                       v7,\n                       (const char *)enrollee,\n                       v7)"
          },
          {
            "evidence_id": "E0001",
            "statement": 37,
            "code": "system((const char *)v14)"
          }
        ],
        "missing": []
      },
      "shell_execution": {
        "value": "unknown",
        "citations": [],
        "missing": [
          "model_budget_exhausted"
        ]
      },
      "reachable": {
        "value": "unknown",
        "citations": [],
        "missing": [
          "model_budget_exhausted"
        ]
      },
      "_final_status": {
        "value": "weak",
        "citations": [],
        "missing": []
      }
    },
    "missing": [
      "model_budget_exhausted"
    ],
    "tools": []
  },
  "sop": null,
  "model_consensus": {
    "samples": 1,
    "agreement": 1.0,
    "minimum_agreement": 1.0,
    "rule": "one focused question per fact"
  },
  "execution_status": "completed"
}
```
