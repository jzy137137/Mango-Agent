# AC20 profile-less 唯一漏报：GetParentControlInfo（round 5）

日期：2026-12-28。来源：clean profile-less v5（cd13821）对比旧 auto_batch v7 baseline。

## 事实

- 旧 `batch.log`：GetParentControlInfo 两条链，64/200/512 no-crash，**1024B crash (SIGSEGV)**（2 条都 crash）
- v5 dynamic.json：相同 endpoint `/goform/GetParentControlInfo`，参数 `mac`/`strcpy`，
  control 302→`/main.html`、bootstrap_path=/main.html（cookie=no）。
  v5：5 个 payload 全 no-crash（2 条链），verdict dynamic_no_crash。
- 新 pipeline dynamic_kwargs 里 `one_shot=False` (external_service)；旧 support profile 的
  dynamic_defaults 里是 `one_shot= true`。这是目前最可疑差异。
- v5 里这 1 个函数是唯一比旧 dynamic_crash baseline (7/7) 少的（6/7）。

## 下一步假设

- 需要测 one_shot/外部服务状态差异；目前 dynamic_runner 对 external_service+one_shot=True
  会拒绝。
- 也需确认 v5 的 payload 是否包含 1024B（如果 max_payloads6 时实际只跑了小尺寸，也是原因）。
- 不能直接声称 one_shot 是根因；需重跑确认。
