# Runtime profile 自动学习（差分 before → solved adapter）

日期：2026-12-26。

## 输入 / 输出

一次人工或 agent 跑通后：
- before adapter：最初失败的 adapter（例如 adapter1）
- solved adapter：成功 probe 的 adapter

`learn_runtime_profile(before, solved, rootfs)` 自动 diff steps：
- `added_steps` / `removed_steps`
- `signature`：新增 steps 引用的、在 clean rootfs 已存在的路径（bin/cfmd、etc_ro、bin/webs、dev/mtdblock 等）
- `host_assets`：copy_host_file 的 src/dst
- `required_steps`：diff 步的说明
- `template_actions`：成功 action 序列

保存到 `mango/dynamic/runtime_profiles_learned.json`（save 同 id 会替换=更新）。
`detect_runtime_profiles(root)` 会加载匹配 signature 的 learned profile（阈值 0.8，可容忍版本新增文件）。

## 实际结果（本次自动学到）

| 目标 | learned id | signature |
|---|---|---|
| Tenda AC18 | learned-275001474b | bin/cfmd, bin/httpd, etc_ro, webroot_ro |
| Edimax BR-6478AC V2 | learned-51605a1f29 | bin/webs, dev/mtdblock0/3/6/7, etc.tmp |

两个 rootfs 的 detect_runtime_profiles 都同时命中 builtin + learned_from_solved_adapter。

## 使用

```
python -m mango.dynamic.runtime_profile_learning \
  --rootfs ROOT --before before.json --solved solved.json \
  --result profile.json --store runtime_profiles_learned.json
```

下一步 AutoRepairLoop 的 staged briefing 会带上该 profile。
