# 发布详情页：能力边界与不证明清单（必读）

适用：WorkBuddy 技能市场详情页 / Harness bundle DETAIL / GitHub Release / PyPI 页面。
版本：v0.38（合并分支：ZIP 生产候选 + v0.37 协议增量）。

本页不是免责声明模板，而是产品规格的一部分。**请把它原样放到用户能看到的地方**，不要把下面的 `does_not_prove` 改成营销话术。

---

## 1. 这个技能证明什么

- 一条记忆由谁、何时、以何种来源与方式写入（提案 + 签名审批 + 哈希链）。
- 删除后本机六层（SQLite / FTS / Markdown / injections / decisions / exports）是否清干净，并给出第三方可离线验证的擦除证明。
- 召回时为什么某条被扣下（状态五档 / taint / clearance / 作用域 / 未合并分支）。
- 本机数据库在某一时刻的链完整性：`python scripts/verify_offline.py store <memory.db> [pubkey]`——只读、无网关、无密钥即可复算。

## 2. does_not_prove（明确不证明）

- **不证明内容为真**。签名只绑定"谁在什么时间说了什么"；`approved_by` / `caller` / `on_behalf_of` 默认是调用方声称，未配置外部身份绑定时 `authenticated=false`。
- **不证明身份归属**。A2A AgentCard / JWKS 绑定只证明密钥持有与操作员 pin 匹配；`attributed` 只是映射文件的说法，proof 恒为 `key_possession_only`。
- **不证明独立见证**。`witness_mode=self_witness`，SCITT `submission=not_submitted`，透明日志只有本机 pin，无第三方 countersignature。
- **不证明跨设备擦除**。证明只覆盖本机 DATA_DIR；系统快照、云同步盘、外部备份、Marvis 等封闭客户端的只读投影需另行销毁。
- **不证明语义等价**。默认检索是词面 + 2-gram；可选 bge-m3 混合召回是向量余弦相似度，不是语义理解，中文同义改写仍可能落空。分差闸门（margin）衡量"是否有明确赢家"，不衡量真伪。
- **不与其他实现比分数**：`quality_report.comparable_to = "none"`。这是事实陈述，不是自谦；本项目的定位是治理闸门，不是检索排行榜选手。

## 3. 历史证书失效（必须在详情页写明）

- 样本库与长期运行的实例里，可能出现 `APPROVAL_SIGNATURES_INVALID count=N`：`verify_offline.py store` 会把**链完整性**与**审批证书签名**分开裁决。
- 原因通常是历史密钥轮换、v0.18 前的回填证书、或私钥更换；`STORE_OK` 只表示链未被改动，不代表每张旧证书都能用当前公钥验证。
- 用户可用 `memory.admin(action=approval_audit)` 交叉核对，并用 `certificate_migrate` 写入一条**签名的迁移说明**（记录 affected ids 与旧/新 key digest）；迁移说明不会让旧证书变有效，也不会改写历史。
- 这不是 bug 被隐藏，而是系统对"过期证据"的诚实表达。

## 4. 一句话定位

> 它是一台本机记忆的**审计与治理闸门**，不是向量库、不是事实裁判、不是跨设备同步服务。买/装之前请先接受上面的 `does_not_prove`。

## 5. 发布检查清单（上架前逐条确认）

1. 详情页同时出现 `does_not_prove`、`comparable_to: none`、`APPROVAL_SIGNATURES_INVALID` 三个关键词。
2. 安装说明包含 `mg_init.py` 一键初始化，不要求用户手写 env 生成密钥。
3. 若启用 `MEMORY_GATE_HYBRID=1`，说明本机 Ollama + bge-m3 是可选依赖；未启动时自动回落词面检索。
4. 若启用 `MEMORY_GATE_REQUIRE_EXTERNAL_APPROVAL=1`，说明必须有独立审批人，否则写入会被拒绝。
5. 私钥绝不进包；页面只给 `.pub` 验签命令。


## 召回可信度边界（2026-12-19）

- **命中不等于可信**：本机记忆库 38 条全部为 `UNVERIFIED`（未附独立证据），`memory.search` 仍会返回内容，但会附 `abstain_reasons` 提示。调用方不得把命中当事实。
- `ACTIVE` 的唯一条件是落库时 `evidence_verified=1`；系统没有事后补证据转 ACTIVE 的路径（防伪造）。详见 GOVERNANCE.md「信任状态：全 UNVERIFIED 是有意设计」。
- 若要共享"可当事实"的内容，走带 evidence 的正规提案 + 审批流程，不要用过程轨迹或用户口头陈述冒充已验证事实。


## 擦除不覆盖派生库（2026-12-19）

- 擦除证明的边界是 `DATA_DIR` 内的 SQLite + Markdown + 导出快照；**明确排除** `any replica outside DATA_DIR`（见 erasure.boundary 原文）。
- 对话库（`~/.conv-db/conversation.db`）与知识库（`~/.conv-db/knowledge.db`）在 DATA_DIR 之外——**擦除不级联到它们**，当前也无 lineage 反向锚点可追溯源记忆。
- 因此"可验证擦除"的诚实表述是：**记忆库内擦除可离线验证，派生库副本不在证明范围内**。
