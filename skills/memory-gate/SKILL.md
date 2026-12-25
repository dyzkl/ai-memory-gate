---
name: memory-gate
description: 本机多智能体共享记忆（三级信任梯度 + 审批/角色/擦除治理）。当需要跨会话、跨智能体查证事实、沉淀决策、理解角色可见性或提交记忆时使用。
---

# memory-gate · Agent 使用指南

这是本机异构智能体（workbuddy / marvis / harness / lobsterai / aipy / Kollab）共用的记忆层。
连接时 `initialize` 已返回 `instructions` 与 `build_id`；本技能补充三库分层与治理规则。

## 三库分层（先选对库，再查）

| 库 | 信任级别 | 何时用 | 对应工具 |
|---|---|---|---|
| **对话库** `conversation.db` | 原料（不可重建，2.2GB，冷） | 需要**原始对话上下文**、逐字证据、谁在何时说了什么 | `conversation.search` |
| **知识库** `knowledge.db` | 派生（可重建，368MB，含证据锚点） | 需要**加工后的条目/claim/证据片段**，或主题/标签聚合 | `knowledge.search` |
| **记忆库** `memory.db` | **权威真相**（唯一写主，10MB，人工审批） | 需要**跨 agent 已批准的规则、决策、当前有效值** | `memory.search`（默认） |

口诀：**查事实默认去记忆库；找证据去知识库；要逐字原话去对话库。**
物理策略 = 两真一派生：只备份对话库与记忆库，知识库可由 `mg store rebuild` 从对话库重建。

## 读：`memory.search` 用法

```json
{"query": "治理", "session": "your-session", "agent": "<你的名字>", "limit": 5}
```

全部 opt-in、默认关闭：
- `llm_expand: true` — 多跳/稀疏查询扩展（响应 `match_mode.llm_expand`）
- `llm_synthesize: true` — 顶层 `synthesis` 合成回答
- `role: "Backend"` — 角色可见性过滤（`match_mode.role_filter`）；**非鉴权**，只控内容可见
- `detail: "compact"` — 精简返回（240 字截断，省 token；默认 full）
- `states` / `valid_at` / `tx_at` / `project` / `include_auto_session` — 高级过滤（默认隐藏 auto_session 行）

返回里的 `build_id` 是核心脚本哈希前 12 位，可用于自证版本；`caller.authenticated=true` 表示已通过 Kollab Hub 可信身份令牌。

## 写：审批硬门（不可绕过）

Agent **不能直接写权威记忆**：
1. `memory.propose`（target/content/source/proposed_by/reason）→ 产生 pending 提案；
2. 人工 `memory.approve`（需独立审批密钥）→ 才成为共享真相。

写入是**一条原子 claim**（不要多段拼一条，否则 `E_NOT_ATOMIC`）。
`policy.json` 为 default deny；无写规则的 agent 会被拒绝。
Kollab Dreaming 的 crystallized 条目只能通过 `mg_crystal_bridge` 变成 propose-only 候选，**绝不自动批准**。

## 拒绝与不确定性

- 返回 `abstention` / `abstain_reasons` / `abstain_recommended` 或 `next_actions` 时：**明确说出记忆库不知道什么，不要猜**。
- `refuse` / `role_filter` 命中时：不要越权回答其它角色的内容。
- `SEMANTIC_BACKEND_UNAVAILABLE` 表示 Ollama 降级为 lexical，可提示 `mg doctor --fix`。

## 自检与帮助

- 机器侧：`mg status`（一屏总览）、`mg_verify_clients.py`（5 端 schema 握手）
- 客户端自检条：`skills/memory-gate/selfcheck.md`（或 `mg selfcheck <agent>`）
- 策略细则：`skills/memory-gate/policy.md`
