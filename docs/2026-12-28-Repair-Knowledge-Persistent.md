# FirmCure R.S：持久化失败签名知识库

日期：2026-12-28。

## 实现

- 新增 `mango/dynamic/repair_knowledge.py`
  - `RepairKnowledge(path)`：加载/保存 JSON
  - `record_attempt(signature, adapter_name)`
  - `record_success(signature, adapter_name)`
  - `lookup(signature)`：attempts / successes / last_adapter / updated
  - schema: `mango-repair-knowledge/1`
  - 只记录 counts + adapter name，不存 payload/凭据
- `AutoRepairLoop(..., knowledge_path=None)`：
  - 失败 -> record_attempt
  - 随后 accepted -> record_success(last_signature, accepted adapter name)
  - `build_repair_messages(..., knowledge_stats)` 把该 signature 历史放进 prompt
- 测试：`tests/test_repair_knowledge.py` 2 个
- 全量 577 passed / 4 skipped
