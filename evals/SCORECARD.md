# memory-gate 成绩单（一页 · 口径标注版，2026-12-24）

> **规则**：每个分数必须写明 metric_kind（检索命中 / 确定性探针 / LLM 判分）、数据集规模、可比性。
> 禁止用裸分数与厂商榜单直接比较。所有结果由 `EVAL_MANIFEST.json` 以 sha256 锚定。

## 核心结果

| 基准 | 指标口径（metric_kind） | 规模 | 结果 | 可比性说明 |
|---|---|---|---|---|
| **LongMemEval-S** | retrieval `recall_any@K`（非 LLM-judged QA） | **500 题全量**（官方 cleaned，hybrid ON） | **@5 .8940 / @10 .9040 / @20 .9100**；tokens/query 5981.7 | 与 [agentmemory 98.6% @10](https://github.com/rohitg00/agentmemory/blob/2d38dafede67d0d4ed920cde94d2106e98825b8a/benchmark/LONGMEMEVAL.md) 同为 recall_any@K，但对方是纯本地 BM25+Vector 无治理链；Mem0 94.4 是 LLM-judged QA 准确率，**不可直比** |
| **COLLABMEM** | 确定性探针通过率（in-process retrieval proxy） | 58 traces / **2858 probes**（官方 core，sha256 已核） | answer **.8974** / route **.9674** / abstain **1.000** / refuse **.0138**；overall .8226 | 方向性对照 [EMNLP 2026 TMS-Graph++](https://aclanthology.org/2026.emnlp-main.1194.pdf) core loose 81.2–87.7%；**非论文 strict/loose LLM-judge 同尺**（缺官方 judge artifact tree）；role 过滤后 refuse 已另测 .997 |
| **LoCoMo** | retrieval `anyhit@10`（非 LLM-judged QA） | 199 题 | **.734**（.623 → .734 via `llm_expand`） | Mem0 92.5 是托管平台 LLM-judged QA + ~7K tokens/query；Zep 同榜厂商自报分差达 26 分，行业公认「没有单一 LoCoMo 分数」 |
| **COLLABMEM C6** | 证据 token 覆盖 / LLM 语义 judge | 116 题 | base_cov **.9224** / LLM judge **.905** | 修正「整句连续匹配」的评分口径 bug 后结果 |
| **生产库实时采样** | `budget.returned_est_tokens` 均值 + 延迟 | 10 条真实查询 | **174 tokens/query**；p50 621ms / p95 999ms | 生产库仅 370 live 记忆；100k 合成库 gate：p50 ~600ms / p95 ~650ms（gate ≤1200/2000ms） |
| **Kollab 0.33 同任务双跑** | retrieval hit@10（真实 `CrystalStore.nudge` vs `memory.search`） | 40 条治理记忆（20 zh + 20 en） | **Kollab .450**（zh 0/20、en 18/20，0.3ms） vs **memory-gate 1.000**（zh 20/20、en 20/20，769ms / 571 tokens） | Kollab 查询分词器仅 ASCII，中文恒空；我们默认隐藏 `auto_session` 行、该集合已排除；结果由 `EVAL_MANIFEST.json` 锚定 |
| **全链路端到端（R1–R5 + Phase A–C）** | 6 层 / 30 项端到端检查通过率 | 验收基线 + 三库 + 隔离治理闭环 + 4 插件 + 双传输 + 运维/审计链监控 | **30/30 (1.0000) `FULLCHAIN_OK`** | 隔离库完成 propose→approve→search→hard forget→forget_verify→proof_verify；生产库零残留；结果由 `EVAL_MANIFEST.json` 锚定 |
| **无状态 HTTP 并发压测** | MCP 2026-07-28 `POST /mcp` 成功率 + 延迟（只读混合 80% search / 20% tools/list） | 20 / 50 / 100 并发，每档 2 req/thread | **100% 全通过**；100 并发 p50 2,152ms / p95 2,280ms；锁冲突 0；进程 13→13 | 常驻单 worker + 全局锁（协议层无状态）；对比每请求新进程时 100 并发 p95 15,288ms；chain_no_new_breaks=True |
| **治理中间件（R6-B1）** | AAIF 控制点通过率（per-request 身份 / SEP-2243 / SEP-414 / 边缘 PDP / 下游无关性 / 审计链） | 7 项 | **7/7 `MIDDLEWARE_OK`** | 零侵入、可插任意 MCP 2026-07-28 HTTP server 前；结果由 `EVAL_MANIFEST.json` 锚定 |
| **派生层体检（P1）** | 隔离副本 knowledge.db L1 覆盖率 / 重复率 / 全量重建耗时 | 149,325 L1 items / 149,325 raw candidate events | 覆盖 **48.44% → 100%**（先隔离副本 +76,994 条 / 72.5s；后生产实跑 16 批补满，现 L1 149,325 覆盖 1.0000，重跑体检 inserted=0 / 3.1s）；dup 9.59% | 生产 knowledge.db 已补满（658MB）；16 条新 L2 claim 均 pending_review；`mg store rebuild --full` 可按 5000/批补满；结果由 `EVAL_MANIFEST.json` 锚定 |

## 建议 C 已落地（身份平权）

Kollab `agent@device` 可信身份已通过 HMAC 令牌接入 `agent_binding`（`mg identity init|issue|verify|status`）；
令牌合法时 `caller.authenticated=true` 且按信任映射覆盖自报 agent，伪造/过期令牌 **fail-closed（E_AUTH_INVALID）**，不再降级为自报身份。

## 绝对领先项（对外可讲）

1. **确定性治理**：propose→approve、外部审批密钥分离、擦除证明、哈希链、COSE/witness/checkpoint、toolface PIN、build_id 自证、连接绑定身份、13 项 acceptance。
2. **多机单写主与统一入口**：launcher + ACCESS.json + gateway daemon + llm_guard + HKCU Run 自启 + 一键 bootstrap。
3. **角色可见性**：COLLABMEM refuse 通过 opt-in `role` 过滤从 .0138 修到 **.997**，与 EMNLP 2026 论文 6.4 节消融结论一致。
4. **工程化验收**：acceptance 13/13（含 5 端动态握手、eval 阈值、100k 延迟门、25 项数据 sha256 锚定）；标准 Agent Skills + 可装卸插件 + MCP 2026-07-28 无状态 HTTP 入口（5 端零配置改动）。

## 已知缺口（诚实标注）

- 无自动抽取/知识图谱（与审批硬门刻意冲突）；未跑 BEAM-100K/10M；COLLABMEM strict/loose 同尺复跑需官方 judge artifact。
- MCP 协议已升 2025-06-18 + `instructions`（2026-07-28 无状态规范待跟踪）。
