# AC20 MIPS caller 字段采集与 sscanf 控制字符分隔（Round 29）

日期：2026-12-29。

> **动态 profile 审计更正**：本页的 pipeline metadata 虽写 profile-less，但其 report
> 目录的 14 个 `auto-loop.json` 均显示动态阶段匹配了 `ac20-httpd` support profile。
> `--no-support-profile` 当时没有传到 `new_firmware_runner` / `auto_loop`。因此这组
> 14/13 数字不是 strict profile-less 结果，已从 benchmark 撤回，需用真正禁用动态
> profile 的 pipeline 重跑。见
> `docs/2026-12-29-Strict-Profile-Audit-Correction.md`。

## 结果

AC20 在严格盲测参数
`--no-support-profile --no-runtime-profiles --no-auto-hints` 下的完整
pipeline v33：

- accepted → `dynamic_done`
- **14 records / 13 positive**
- repair：2 rounds 后 accepted；1 次模型调用、8812 tokens、213.1s
- 12 次 report 间服务重启全部 `status=executed / ok=true`
- pipeline metadata：
  - `profile_assisted=false`
  - `support_profile_used=false`
  - `runtime_profiles_used=0`
  - `auto_hints_used=false`
  - `hints_count=0`
- `evidence_validator validate`：`ok=true / warnings=[] /
  blind_evidence=true`
- truth（`data/truth-ac20.json`）：
  `tested_truth=14 / tp=13 / fn=1 / recall=0.9286 / precision=null`
- 新增动态命中：**`sub_48E628`（C0017）**
- 唯一 tested miss：`fromSetWirelessRepeat`（C0004，Round 27 已纳入）
- truth19 仍未测试 5 个：`formSetRebootTimer`、`fromAdvSetMacMtuWan`、
  `set_qosMib_list`、`sub_46A2AC`、`TendaTelnet`

## 通用改动 1：binary-derived caller companion fields

Round 28 已把 helper 链的 `source.location` caller 映射到注册 endpoint，
但 C0017 仍 `dynamic_no_crash`。Round 29 检查调用者 `fromSetIpMacBind`
（`0x48ea68`）发现它先读取 `bindnum`（默认 `"0"`），`atoi(bindnum)` 必须
在 `0..32` 才进入遍历 `list` 的循环；而 `list` 非空、`bindnum=0` 时循环
直接退出，helper `sub_48E628` 根本没有被调用。这个字段不在 C0017 的
report 链中，也不在页面 JS 中。

新增通用静态采集（不按固件名硬编码）：

1. 新增 `mango/analysis/binary_fields.py`：
   - 用可选依赖 `capstone` 解码 **MIPS32 ELF** 的 caller 函数（到第一个
     `jr $ra` 为止）；
   - 从函数 prologue 计算 PIC `$gp`，跟踪 `lw $v0, off($gp)` / `lui $v0`
     得到的字符串基址，读取随后装入 `$a1` 的字符串字面量；
   - 按字段名规则（`[A-Za-z_][A-Za-z0-9_]{1,31}`）、敏感词排除、
     去重和 limit 过滤，返回 companion 字段候选；
   - 缺少 capstone、非 MIPS32 ELF 或读取失败时返回空列表，保持旧行为；
2. `dynamic_runner` 在 `caller_queue=True` 且 endpoint 由
   `caller_endpoint_for` 解析时，采集 caller 字段并合并进
   `companion_fields`（不覆盖页面表单默认值）；值为现有的
   `_benign_page_value`（`bindnum -> "1"`）；
3. `requirements.txt` 增加 `capstone>=5`。VM 上通过本地 Linux wheel 安装，
   且必须装到 root 运行环境（`python3 -m pip install` 系统级），否则
   `sudo python3` 看不到用户 site-packages，采集会静默返回空列表。

本地对 AC20 `httpd` 的验证结果：

```text
extract_caller_fields(..., 0x48ea68, primary="list") -> ["bindnum"]
extract_caller_fields(..., 0x481b1c, primary="list") -> []
```

即 C0017 的 callers 采集到 `bindnum`；C0016 的 caller `formSetVirtualSer`
只有已知的 `list`，没有额外字段。

## 通用改动 2：sscanf 分隔符的控制字符转义

C0017 chain 0 的同一函数 sibling `sscanf` 格式为
`"%[^\r]\r%[0-9a-fA-F:]\r%s"`，其中 `\r` 是控制字符转义，不是反斜杠。
旧 `_delimited_guard`：

- 把分隔符捕获成 `"\"`，生成了 `A\B\C` 形式的错误载荷；
- conversions 正则只匹配 `%[^...]` 和 `%X`，漏掉 `%[0-9a-fA-F:]`、`%17[...]`
  等 scan-set/width，导致 segments 数错误（C0017 应为 3，旧算出 2）。

Round 29 修复：

- `\r`、`\n`、`\t`、`\0`、`\\` 转义还原为真实控制字符；
- conversion 正则支持可选宽度和长度修饰（`hh/h/ll/l/L/j/z/t`）、scan-set
  与 `%[^...]`，并排除 `%*c` 等抑制赋值转换；
- 原有分隔符（`.`、`,`、`:` 等）行为不变。

结果 C0017 chain 0 的首个 64B 载荷仍 `no-crash`，第二个载荷

```text
POST /goform/SetIpMacBind
bindnum=1&list=A%0DBBBBBBBBBBBB...%0DC
status=crash, signal=SIGSEGV
```

命中 `strcpy`。chain 4（`sprintf`，format 字面量）5 个载荷均 `no-crash`。
C0017 本轮共 7 个载荷、control `no-crash`、无 `auth-required`/`no-listener`。

## 6 case 与全量测试

- Round 28 最终代码（Round 20 回归）：6 case 21/22，全部 rc=0；
- Round 29 改动中，caller 字段采集只在 `caller_queue` 时触发（现有 6 case
  report 集 helper 候选为 0）；`_delimited_guard` 控制字符修复会在 6 case
  重跑中覆盖可能含 `\r`/`\n` sscanf 格式的链，因此需要重新验证；
- Round 29 最终代码的 6 case 重跑（Round 21）：**21/22**，6 个
  `case_runner` 全部 `rc=0`，仅 DIR-816L 仍漏 `sub_40f700`，见
  `docs/2026-12-29-Six-Case-Regression-Round21.md`；
- 全量测试：**Ran 762 tests / OK (skipped=4)**（设置
  `MANGO_AC20_BINARY` 运行 MIPS harvester 检查；未设置该环境变量时
  `skipped=5`，其余相同）。

## 限制

- C0017 的命中依赖 caller 函数可被支持的 MIPS32 capstone 解码，且
  `bindnum` 必须由本机 binary 的 caller 字面量采集到；缺少 capstone 或
  非 MIPS32 caller 时不会猜测补充字段；
- C0004 仍为 tested miss；truth19 还有 5 个函数未测试；
- `dynamic_no_crash` 不是安全；无负例 truth，precision 仍为 `null`；
- blind metadata 通过只说明未用 profile/hints，不等于外部独立复现。

## 证据

- `docs/evidence/2026-12-29-ac20-binary-caller-companions-v33/`
  - `result.json`、`accepted-adapter.json`、`validate.json`、`truth.json`
  - `pipeline.log`
  - `remote-dynamic/C0016/dynamic.json`、`dynamic.md`
  - `remote-dynamic/C0017/dynamic.json`、`dynamic.md`
  - `full-test.log`、`full-test-noenv.log`
