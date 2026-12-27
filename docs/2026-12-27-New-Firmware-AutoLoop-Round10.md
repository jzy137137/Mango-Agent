# 新固件自动闭环 Round 10：联网 DeepSeek AutoRepairLoop（未 accepted）

日期：2026-12-27（goal-d096d929）。

- 用 `mango.core.credentials.load_key('MANGO_AGENT_API_KEY')` 解密 Windows DPAPI key（不写明文）后启用联网。
- VM 无外网，所以 AutoRepairLoop 在 Windows host 跑；attempt_fn 用 SSH 让 VM 的
  `adapter_executor --snapshot` 实跑 adapter（和之前 blindfix 一样）。
- 输入：fresh/已存 staged + fresh composer 的 proposed adapter（5 actions）。
- 结果：DeepSeek online loop 很快跑完 4 rounds，3 calls，status `budget_exhausted`，**未 accepted**。
- 失败原因：四轮都 step_failed at `Start HTTP Service` / `Start HTTP Service via rcS`，错误固定为
  `FileNotFoundError: [Errno 2] No such file or directory: 'chroot'`。
- 看 adapter 的 `start_process.env`：`{"PATH": "$PATH:/etc/ath"}` 是字面量（没有展开）,
  子进程环境 PATH 因此找不到 chroot（可能也丢了 /usr/bin 等）。
- 下一个修复点：给 repair prompt 明确指示不能把 `$PATH` 当 literal；或 AdapterExecutor 对
  `start_process.env.PATH` 支持展开/校验；然后用 deepseek 再跑 2-4 rounds。
- online version 速度明显快于 local Qwen（4 rounds 远小于 900s）。
