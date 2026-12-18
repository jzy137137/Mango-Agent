# 分析流程

> 面向初读者的完整三条线流程图（规则 / 大工具 / 小工具）见
> [`STATIC_THREE_LINES.md`](STATIC_THREE_LINES.md)。

## 1. 双模式

```mermaid
flowchart LR
    A[固件 rootfs] --> B[攻击面扫描]
    B --> C[候选函数]
    C --> D[IDA 链提取]
    D --> E[证据适配]
    E --> F[规则门]
    F --> G[函数级 keep]
    G --> H[过滤]

    F -->|有模型| J[模型取证]
    J --> K[evidence ledger]
    K --> G
    H --> I[dynamic-queue]
    I --> DYN[动态验证]
```

模型不改变 `G/H/I` 的规则，只改变链的 `review_status`。动态验证只消费 `dynamic-queue` 里的 keep 代表链。

## 2. 单函数细节

```mermaid
flowchart TD
    A[函数地址] --> B[IDA decompile]
    B --> C[入口 xref / callers]
    C --> D[flow_analysis]
    D --> E[source → sink 链]
    E --> F[端点证据]
    E --> G[鉴权证据]
    E --> H[数据流参考]
    F --> I[rule_gate]
    G --> I
    H --> I
    I -->|demoted| J[结束]
    I -->|ambiguous| K[模型/规则事实]
    K --> L[controller]
    L --> M[function_keep]
    M --> N[keep / filtered / demoted / unresolved]
```

## 3. 模型取证循环

```mermaid
sequenceDiagram
    participant C as Controller
    participant L as LLM
    participant T as Registered tools
    participant E as Evidence ledger

    C->>L: packet + prompt + SOP
    L-->>C: facts / tool requests
    alt tool requests
        C->>T: execute
        T-->>E: tool result
        E-->>C: evidence
        C->>L: updated packet
    else facts
        C->>C: validate citations + SOP
        C-->>E: facts / missing
    end
```

## 4. 事实字段

```text
input_controlled
propagation
guard_effective
shell_execution
reachable
write_exceeds_capacity
```

每个 definite 事实都要有：

```text
evidence_id + statement
```

没有引用只能答 `unknown`。

## 5. 最终状态

```text
keep       规则保留
filtered   函数级过滤掉
demoted    规则明确降级
unresolved 证据不足，无法判断
```

`dynamic-queue` 只包含 `keep`。

## 6. 动态验证

```mermaid
flowchart TD
    A[dynamic-queue] --> B[读取 keep 代表链]
    B --> C[生成 PoC/请求]
    C --> D{有 qemu/chroot?}
    D -->|没有| E[not-run：只生成 PoC]
    D -->|有| F[起服务 + 对照组 GET /]
    F --> G{对照组正常?}
    G -->|否| H[env-broken：整轮未验证]
    G -->|是| I[逐条发载荷]
    I --> J{崩溃/命令副产物?}
    J -->|是| K[dynamic_crash / dynamic_confirmed]
    J -->|否| L[dynamic_no_crash]
    I --> M{服务没起来?}
    M -->|是| N[no-listener：未验证]
```

动态结论：

```text
dynamic_confirmed   命令执行证据
dynamic_crash       崩溃证据
dynamic_unverified  环境/服务/错误页导致未验证
dynamic_no_crash    全部 no-crash
```

硬规则：

```text
no-listener 不是 no-crash
对照组崩了 → env-broken
no-crash 不是安全证明
```
