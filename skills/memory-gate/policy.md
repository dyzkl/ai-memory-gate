# memory-gate 策略细则（Agent 简版）

## 信任梯度（三库）

- **对话库 conversation.db** = 原料。不可重建、不可修改；用 `conversation.search` 查逐字证据。
- **知识库 knowledge.db** = 派生。可由 conversation 重建（`mg store rebuild`）；`knowledge.search` 查条目/claim/证据片段。派生层的内容**不是权威真相**。
- **记忆库 memory.db** = 权威真相。人工审批过的规则/决策/当前有效值；`memory.search`。

## 写入（default deny）

- `policy.json` 默认拒绝；每个 agent 有显式 `write` 命名空间与 `clearance`。
- 只能 `memory.propose`；`memory.approve` 需人工 + 独立审批密钥（`MEMORY_GATE_APPROVAL_KEY_PATH`），自批会被拒（`MEMORY_GATE_REQUIRE_DISTINCT_APPROVAL_KEY`）。
- 一条记忆 = 一条原子 claim；多行/多段会被 `E_NOT_ATOMIC` 拒绝。
- 没有写规则的 agent 会被 `E_POLICY_DENY` 拒绝（例如 Kollab Dreaming 仅能经 `mg_crystal_bridge` 写入 `notes/kollab-crystal/*` 成为 pending）。

## 角色可见性

- `memory.search(role="Backend")` 只返回该角色可见内容（`match_mode.role_filter`）；这是**内容可见性**，不是鉴权。
- 越权请求应被拒绝，不要绕过 role 过滤作答。
- 默认隐藏 `auto_session` 行（`include_auto_session:true` 才返回）。

## 擦除与可验证

- 擦除不可逆；`erasures` 表 + 哈希链 + 证明可用 `verify_offline.py` 离线验证。
- 被擦除/被取代的旧值不会出现在默认检索中（价值级 tombstone + `superseded_by`）。
- 任何 agent 承诺「已删除」必须有擦除证明，不要凭口头。

## 身份与审计

- `caller.authenticated=true` 仅当通过 Kollab Hub 身份令牌（`mg identity` HMAC，300s 窗口）验证。
- 未验证时 `caller.authenticated=false`，`agent` 只是自报；ssh 桥会把身份强制绑定为 `remote-DYZ`。
- 每次注入进入 `injections` ledger；执行回执在 `execution_receipts`（哈希链）。
- `build_id` 是核心脚本内容哈希前 12 位；与 `mg status` 或 `mg verify_clients` 的 expected 不一致即版本旧/进程未重启。
