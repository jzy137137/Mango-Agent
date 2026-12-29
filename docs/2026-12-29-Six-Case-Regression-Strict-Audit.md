# 6 case 回归：strict profile 审计与动态修复后的当前代码

日期：2026-12-29。

> 后续更新：Round 12 已用包含 service identity gate 的当前代码重跑这条 6 case
> 路径，仍为 21/22、6 个 rc=0；见
> `docs/2026-12-29-Six-Case-Regression-Round12.md`。该 6 case 路径不是 strict
> profile-less，多个 case 仍使用 support profile。

## 结果

| case | 实测 / tested truth | 漏报 | 耗时 |
|---|---:|---|---:|
| D-Link DIR-615 C2 | 2/2 | — | 21.7s |
| D-Link R32 | 3/3 | — | 21.0s |
| D-Link M60 A1 1.12.B01 | 3/3 | — | 11.6s |
| D-Link DIR-816L 2.06.B01 | 5/6 | `sub_40f700` | 224.8s |
| Edimax BR-6478AC V2 | 6/6 | — | 529.5s |
| D-Link M32 A1 1.11B02 | 2/2 | — | 3.7s |

合计 **21/22 = 95.5%**；6 个 `case_runner` 全部 `rc=0`。Edimax 仍为 6/6，
另有 26 个 truth 之外的 tool-only positive；DIR-816L 仍只漏 `sub_40f700`。
本轮没有新增 truth 漏报。

## 与之前的关系

- 本回归在 AC18 true-strict 和动态阶段修复之后运行。此前 Round 20–22 的
  strict 结果有动态 profile 泄漏，不能作为 strict benchmark；6 case 是
  `case_runner/auto_batch` 路径，和 strict profile-less 口径分开记录，因此
  这条 21/22 结论仍可保留。
- 动态修复（中间 `auth-required` 继续、首轮已有 positive 不 retry 覆盖、
  coverage pass 等）没有使 6 case 回退。
- 全量测试：`Ran 782 tests / OK (skipped=4)`（设置 `MANGO_AC20_BINARY`）。

## 环境备注：M32 rootfs 的遗留 patch

第一次运行 M32 case 时失败：

```text
ValueError: unreviewed M32 httpd SHA256:
7cb5d8ccc4e1042cdf7873ff7d9c5a5db256198cddcbc99f9d3de8f97c8a8009
```

这是之前 M32 harness 中断后留在 rootfs 的 mode patch（`sub_422A80` 的
无线模式 patch）没有恢复。审核过的干净二进制 SHA 为
`da9265da6dcc9f50b76d0a6d9ba578f260427c3f162cbd1abadf354a8a467bd8`。使用
`/home/vboxuser/cross-fw/dlink-m32/rootfs.clean-restored-20261228/usr/bin/httpd`
恢复后，同一 M32 case `rc=0`、2/2、3.7s；M32 失败不是当前代码回归。

## 命令与证据

每个 case 使用：

```text
python3 -m mango.dynamic.case_runner cases/<case>.json --workdir <workdir>
```

证据：`docs/evidence/2026-12-29-six-case-regression-strict-audit/`

- `logs/*.log`、`*/case-result.json`
- `rc.txt`、`run.log`
- `full-test.log`
- `six-case-strict-audit.tar.gz`（上述结果的打包）
