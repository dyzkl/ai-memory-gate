# HOOKS — 三库共享记忆的 7 个钩子点（2026-12-20）

不是 80+ 个，但每一个都对应三库流水线的一步：**对话（原料）→ 知识（加工）→ 记忆（可信）**。
钩子都是本机 Python / 计划任务，可被第三方调用或替换。

| # | 事件名 | 何时触发 | 实现 | 作用 |
|---|---|---|---|---|
| 1 | `session_settled` | 窗口计划任务 `MemoryGate-AutoIngest`（30min）/ 手动 `mg_auto_ingest.py` | `mg_auto_ingest.py` | 扫描已 settle 的会话 → 摘要 → 候选 |
| 2 | `capture_filter` | 每个候选进入前 | `mg_sanitize.py`（`extract` / `extract_summary` 接入） | 剔旧 task/assignment/reminder，防指令污染 |
| 3 | `capture_propose` | hook 成功 / 采集时 | `mg_capture.py` → `memory.propose` | 生成 pending 提案（不自动通过） |
| 4 | `session_end` | 会话结束时（opt-in hook） | `mg_hooks.py` | 只 propose；与 Kollab 无关 |
| 5 | `change_sync` | TRACKED 文件变更后 | `mg_sync.py`（commit / watch） | CHANGELOG / BROADCASTS 变更广播 |
| 6 | `drift_check` | 配置/清单/契约不一致时 | `mg_config.py` / `mg_sync.py check` / `mg_contract.py` | 报 CONFIG_DRIFT / SYNC_DRIFT / CONTRACT_DRIFT |
| 7 | `review_queue` | 待审提案 / 自动候选 | `mg_review.py` / `memory.admin(...)` | 审批队列（人审） |

## 三库派生（build 不是 hook，但一条流水线）
```
conversation.db --(mg_build.py l1)--> knowledge_item L1
                --(mg_build.py l2)--> knowledge_claim candidates (pending_review / needs_review)
                --(mg_build.py l3)--> item_tag topics
Kollab crystal --(mg_crystal_ingest.py)--> knowledge_claim KCRYSTAL (pending_review)
```
再经人/第二身份复核 → `memory.propose` → 审批 → `memory.db`。

## 调用
- 手动：`python scripts/mg_hooks.py ...`、`python scripts/mg_auto_ingest.py`、`python scripts/mg_capture.py ...`
- 自动化：Windows 计划任务 `MemoryGate-AutoIngest`（每 30 分钟，Enabled）
- 无网络、无常驻服务；每个钩子都幂等（按 uid / key）。

## 扩展
要加一个新来源/新事件：按 `connectors/README.md` 写 connector，然后在钩子里调用即可；不需要改 9 个 MCP 工具（schema 冻结）。
