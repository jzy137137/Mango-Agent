# FirmAgent 第一段：coverage-guided request corpus fuzzer（第九轮）

日期：2026-12-29。前几轮主要补 runtime、init、service identity；这一轮开始
补长期目标里长期未动的输入发现侧：FirmAgent 式覆盖引导请求 fuzzing。

## 已有基础

`dynamic_coverage` 已经能在 qemu-user `-d exec,nochain` trace 下提取 guest
基本块 PCs；`dynamic_coverage_feedback` 已经有：

- 长度翻倍；
- schema/type 变异；
- guard/required field 组合；
- 用基本块 coverage 增量决定是否保留；
- 初始输入依赖信号（coverage delta，仅 proxy，不是 taint）。

它缺的是：变异的变异、跨 generation 的种子队列、全局已尝试值去重。

## 这轮实现了什么

### 1. request_fuzzer.py

新增确定性 mutation operator `mutations_for_value`，包括：

- 已有 typed variants（integer/boolean/null/array/object/string）；
- 空值、单字节、NUL、换行、CRLF；
- slash/dotdot/Windows dotdot/percent 编码路径；
- `%s` / `%08x.` 格式串、shell substitution、backtick、brace、JNDI tokens；
- JSON 结构 token；
- 最大长度字符串、重复、前后缀、截半。

所有值去重并截断到 `max_length`。

### 2. bounded corpus loop

`fuzz_request`：

- 先测 base request 的 PCs；
- 每个 corpus 项作为 parent，变异 source value；
- 每次运行都产出 coverage PCs；
- 只有带来**新的 guest PC** 的候选才进入下一代 corpus；
- 全局维护已尝试 value 集合，避免不同 parent 重复同一变异；
- crash 立即标记 positive 并停止该 chain 的 fuzzing；
- 有 `max_candidates`、`max_generations`、`max_corpus`、`max_length` 硬上限；
- 输出保留 base、corpus 谱系（parent/generation/operator）、attempts、
  new_coverage 和 positive attempts。

不把它叫 taint：coverage 增量只能说明输入走入了不同路径，不能证明哪个字段
传播到了 sink。

### 3. 接入 coverage feedback

`dynamic_coverage_feedback.run_for_folder` 新增可选参数：

```text
firmagent_candidates=0
firmagent_generations=2
firmagent_max_corpus=8
```

- 默认 0，保持旧调用行为；
- 在已有 length/field/schema 阶段之后，对仍未 positive 的 chain 运行 corpus
  fuzzer；
- 初始 seen 集合传给 fuzzer，避免把已有 coverage 当新发现；
- base value、长度变异值、schema 变异值作为 tried values；
- fuzzer 的结果写入 `coverage-feedback.json` 的 `chains[*].firmagent`；
- corpus fuzzer 找到 crash 时同样进入 `positive_chains`；
- 输入依赖信号现在也计入 firmagent attempts 的 new PCs。

### 4. 新固件 coverage pass 默认启用小预算

`new_firmware_runner._run_coverage_pass` 默认使用：

```text
firmagent_candidates=4
firmagent_generations=2
firmagent_max_corpus=6
```

因此 strict/profile-less 的新固件 coverage pass 现在会在原有 coverage
反馈后追加一个很小的 corpus fuzz 预算；旧 auto_loop 的 coverage 调用不受
影响（默认 0）。

## 验证

- Windows 全量：`Ran 843 tests / OK (skipped=6)`；
- VM（POSIX）定向：`141 tests / OK`，覆盖 init runtime、blockers、
  AutoRepairLoop、new-firmware runner/pipeline、coverage feedback 和
  request_fuzzer；
- 单元测试覆盖：
  - mutation 集合含类型/边界/控制字符；
  - 第二 generation 只从 coverage-adding seed 衍生；
  - crash 立即停止并记录 positive；
  - initial_seen 提供时不再重复 base collection；
  - 缺 param/base collection 失败不会伪造结果；
  - coverage feedback 默认不触发 fuzzer，开启后正确合并 positive。

## 真实环境尝试与边界

在 VM 上用 DIR-615 的一个既有 `dynamic_no_crash bof` 文件夹做了真实
coverage feedback hook 尝试（复制 rootfs，避免动原 rootfs）。结果是在进入
corpus fuzzer 之前，base coverage collection 已经返回 crash，因此 chain 在
已有阶段就被标 positive，`firmagent` 阶段被跳过。

所以当前状态应诚实表述为：

- corpus mutation/保留/代数逻辑由单测验证；
- coverage feedback 的 hook 与正例合并由单测验证；
- **还没有一个真实 qemu 环境下非 crash base 完成 multi-generation corpus
  fuzzing 的正例记录**。

## 仍然缺什么

1. **第 9 轮结束时没有把 LLM taint/PoC 接入新固件流程**：底层
   `dynamic_poc_assist` / `taint_assist` 已存在，但没有读取 corpus 证据或在
   pipeline 后处理；第 10 轮已补上，见
   `docs/2026-12-29-FirmAgent-LLM-Taint-PoC.md`。真实模型 smoke test 仍未做。
2. **协议覆盖窄**：mutation 只操作 URL-encoded 单一源字段，不支持 JSON
   嵌套对象、REST 路径参数、multipart、XML、graphql 等。
3. **没有真实 qemu 正例**：如上面所述，真实 DIR-615 fixture 的 base 已经
   crash，corpus 阶段没有执行。
4. **没有跨 chain 的语料共享**：corpus 是单个 chain/request 内部循环，
   不同函数/endpoint 不共享种子。
5. **没有把结果反馈回静态/LLM 修复循环**：fuzzer 结果进入
   `coverage-feedback.json` 和 positive_chains；第 10 轮已把紧凑 corpus 摘要
   送入 LLM taint/PoC 数据包，但尚未反馈到静态修复循环。
6. **仍然没有真正的 coverage edge 级新信号**：当前使用 QEMU basic-block
   PC 集合，不是完整 edge/branch coverage。
7. 第 9 轮结束时 service identity 仍是 session 级；第 11 轮已加入请求级
   gate，见 `docs/2026-12-29-Service-Identity-Request-Gate.md`。init/wait
   配置仍未完整进入 conditions digest。第 13 轮已加入 TinyEMU RV64 参考板
   runner，但尚无目标固件 qemu-system tier。

证据：

- `docs/evidence/2026-12-29-firmagent-corpus-fuzzer/windows-full-test.log`
- `docs/evidence/2026-12-29-firmagent-corpus-fuzzer/vm-targeted-tests.log`
- `docs/evidence/2026-12-29-firmagent-corpus-fuzzer/firmagent-fuzzer-real2-summary.json`
  （真实 DIR-615 fixture 的 base coverage 已 positive、corpus 阶段被跳过的记录）

第 10 轮已开始 LLM taint/PoC 接入。下一轮仍应找一个 base 不立即 crash 的
真实 qemu 结果完成多 generation corpus 正例，并补 JSON 协议变异与真实模型
smoke test。

## 后续更新（2026-12-30）

真实 qemu 非 crash base 的 multi-generation corpus 已在 Tenda AC15
`C0179-a0/formSetCfm` 上跑通：2048B 真实 row、cfmd + shim/NVRAM、认证
pre-requests 下，base no-crash，generation 1 的 `type:array` 新增 14 PCs、
corpus=2，并实际执行了 generation 2 的 4 次尝试；36 次尝试全部 no-crash，
尚无真实 corpus crash/positive。详见
`docs/2026-12-30-FirmAgent-Real-MultiGeneration-Corpus.md`。

## 后续更新（Round 34，2026-12-30）

`fuzz_request` 现支持可选的 `report` + `guard_field_limit`（默认 0）。启用
后，每代父节点会先用 report-wide `guard_fields.field_candidates` 生成有界
guard-field/多字段候选，并记录完整 `fields`；guard 父节点的源值变异用独立
`(value, fields)` 去重，故多字段可跨代保留。只支持 form/query，缺 report
或不支持 channel 时 fail-closed。

真实 AC15 `C0179-a0/formSetCfm` 2048B row 的同环境 A/B：`guard_field_limit=0`
仍为 36 次尝试、两代、positive=false；`guard_field_limit=8` 在 generation 1
第一个 guard-field 候选即命中 crash（`funcname=save_list_data` 等 5 字段，
1949 PCs、+41、SIGSEGV、5.4s）。这是 guard-field corpus positive，与既有
field_guard 阶段同类，不是源字段-only 多代 positive，也不是新漏洞发现；
仍为 runtime-assisted、非 strict。详见
`docs/2026-12-30-AC15-Guard-Field-Corpus-Positive.md`。
