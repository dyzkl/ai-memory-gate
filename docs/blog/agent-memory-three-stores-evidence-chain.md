# Agent Memory 的三库与证据链

**副标题：让「为什么信这条」变成可验证的 —— 一个治理型 agent memory 的 design notes**

> 状态：草稿（未发布）。作者：memory-gate 项目 · 2026-12-26 · 许可：MIT。

---

## 摘要

多数 agent memory 产品回答的是「记得住吗、查得到吗」。但当一个 agent 拿一条记忆去做决定时，
还有三个更难的问题：

1. **谁批准的？**（还是它自己写进去的）
2. **凭什么？**（原始出处在哪里，能不能回溯到一句原话）
3. **删掉了吗？**（删了以后有没有可验证的证明）

这篇文章提出一个设计：把 agent memory 分成 **RAW → DERIVED → GOVERNED 三库**，
把「审批、证据锚点、可验证擦除」做成默认，而不是可选。
这不是一篇跑分文——文中所有数字都是我们自己小系统的实测，也把局限写在最后。

---

## 1. 为什么是「三库」

大多数系统只存一层：向量或图里的「事实」。我们把它拆成三层，因为它们的**性质**不同：

| 层 | 是什么 | 能不能重建 | 例子（实测） |
|---|---|---|---|
| **RAW** | 原始对话/事件，逐字 | **不能**（不可替代的证据） | conversation.db：278,028 events / 3,178 sessions / 2.2 GB |
| **DERIVED** | 从 RAW 抽出的索引、claim、证据指针 | **能**（可重建） | knowledge.db：149,325 L1 items / 660 claims / 139,137 evidence |
| **GOVERNED** | 经审批的「我们愿意拿它做决定」的真相 | **不能**（是人的决定） | memory.db：415 memories（373 live）/ 181 approvals / 7 erasures |

**信任梯度**：RAW → DERIVED 是机器可做的抽取；DERIVED → GOVERNED 必须经过
**propose → approve** 的闸门。没有任何路径让 agent 自己把一条抽取直接变成权威记忆。

为什么不用一层？因为「重建」的代价不同：DERIVED 坏了可以重建（我们实测：72 秒从 RAW
补 76,994 条到 100% 覆盖）；RAW 没了就没了（因此只给 RAW 做冷备）；GOVERNED 是人的批准，
不可重算。

---

## 2. 写入只有一个门：propose → approve

- `memory.propose`：提交一条候选（target / content / source / evidence）。
  - 敏感数据会被拒；无来源的会被标记；可疑注入会进 quarantine。
- `memory.approve`：由**另一个 key**（审批 key ≠ 写入 key）签名。审批动作本身进入
  签名链（approval payload + chain_hash）。
- 我们把它做成一个不变量：**agent 永远不能 approve 自己的提议**（不只是看名字，还看签名 key 不同）。

在这套规矩下我们跑了 181 次批准、415 条记忆（373 条 live）——每条都能回溯：
`memory_id → proposal_id → approved_by / signer_kid → signature → chain_hash`。

---

## 3. 证据链：从「记忆」走回「原话」

一条 GOVERNED 记忆应该能回答「为什么信这条」。我们的 `mg why <memory_id>` 会打印：

```
memory_id=1 target=project/strategy/v41_params state=ACTIVE
  source=user-stated provenance=asserted claim_type=user_fact
  proposed_by=workbuddy ts=2026-12-14T08:21:34+00:00
  approved_by=human-operator signer_kid=hVIxa2Gt… sig=390fd552… chain=e7092ad3…
  anchor event_uid=9be67f13764fa17bf024 source=workbuddy time=… matched=24
  snippet: ……
```

结构上是一张 DAG：

```
RAW event (event_uid + sha256)
        │  evidence_anchor (LIKE 匹配、记录 matched_len)
        ▼
GOVERNED memory ── proposal ── approval(signature, signer_kid, chain_hash)
        │
        ├── derived_from → 父记忆
        └── children ← 引用它的下游
```

**诚实的现状**：evidence anchor 我们回填到了 **240 / 373（64.3%）**，
但很多锚点指向的是「出现该文本的 RAW 事件」（tool 日志 / 摘要），不一定是**最初来源**——
我们统计 role/type：tool/result 67、reasoning 53、function_call 30、message 29……
而 `derived_from` 与 `claim_events` 目前还是 0。**证据链是架构，不是已完成的数据**——
这是下一阶段要补的：anchor 质量分级 + 写入时记录 anchor。

---

## 4. 可验证的删除：ed25519 erasure proof

「删了」应该有证明。每次 hard erase 我们写一条 **proof**：
包含被擦对象的 value_hash、时间、原因、operator，以及 **Ed25519 签名**（公钥随 proof 保存）。

- **离线可验**：任何人只要拿出 proof JSON，用 `verify_offline` 或几十行 Ed25519 代码即可验签。
- 我们还保留 tombstone 与 `forget_verify` 双通道：证明被擦内容真的从检索中被过滤。
- 现有 7 条 erasure proof。
- 注意诚实边界：**逻辑删除 ≠ 物理删除**。备份、Git 历史、日志中可能还有副本——
  proof 证明的是「在声明范围内已擦除」，范围必须写清楚。

---

## 5. 可携带的证明：Memory Passport（.mgpack）

如果证明只能在原机器上验，它就不算证明。**Memory Passport** 是一个 zip：

```
manifest.json    format / counts / file sha256 / content_sha256 / Ed25519 signature + public key
memories.jsonl   当前 governed 记忆
approvals.jsonl  审批签名
erasures.jsonl   擦除证明
README.md
```

`mg passport verify <file>` **不需要数据库、不需要网络**：重算所有文件 hash，再验 Ed25519 签名。
实测：导出 373 条，任一字节被改 → `PASSPORT_FAILED file hash mismatch`；
在只剩 `mg_passport.py + ed25519_mini.py + .mgpack` 的干净目录里照样 `PASSPORT_OK`。

**一句话**：把「证据包」变成像 PDF 一样可以发给别人、对方可以离线验证的东西。

---

## 6. 多机：签名复制日志（git-native）

多机共享不一定需要服务器。我们把变更写成**追加式签名事件日志**：

```
{seq, prev, ts, memory_id, target, content_sha256, value_hash, state,
 public_key, alg, signature, chain_hash}
```

body 的 Ed25519 签名 + `chain_hash = sha256(canonical(body) + signature)`，
下一行的 `prev` 就是上一行的 chain_hash → **改写任何一行都会断链**。
传输用 Git：`git pull` 即同步；任何一台机器都能离线验证。
我们的 demo：A → bare remote → B 两个 clone，373 条事件 `REPLOG_VERIFY_OK`、`REPLOG_GIT_SYNC_OK`。

（仍缺：真实第二台机器的验证——我们只有一台机。）

---

## 7. 一个容易混淆的点：MCP-GOV-1 不是「记忆产品评分」

我们也做了一个 7 项治理 conformance kit（`MCP-GOV-1`：traceparent / trace 传播 /
Bearer fail-closed / header-body guard / edge PDP default-deny / downstream-agnostic /
hash-chain audit），参考实现 7/7。

但要说清楚：**这是给「站在 MCP 前的治理层（gateway）」的 profile**，不是给 FAVA Trails /
Hindsight 这类记忆产品的评分卡——它们不是网关，没理由实现 Mcp-Method header guard。
正确的比较是 **GOV-ASSESS（能力记分卡）**，以及「把治理层放在产品前面」的**组合合规**。

---

## 8. 我们知道的局限

- **没有一个外部用户**；全部测试都是自测（30/30 全链路、13/13 acceptance…）——能拦回归，
  不等于被市场验证。
- **1 个人维护**；~34k 行 Python，TRACKED 121。
- **证据锚点质量**：64.3% 覆盖，但大量锚到日志/摘要而非最初来源；derived_from/claim_events=0。
- **多机未验证**：只有同机 git clone 演示。
- **没有真实标准**：MCP-GOV-1 也只是我们的 profile v0.1，无第三方采用。

---

## 9. 三条可带走的教训

1. **分层**：RAW（不可重建）/ DERIVED（可重建）/ GOVERNED（人的决定）性质不同，
   别把他们塞进一个向量库。
2. **默认拒绝**：agent memory 的写入必须过 propose→approve 闸门；审批要用不同的 key。
3. **证明要离线可验**：能被第三方在无数据库、无网络下验证的签名/哈希，才算证据。

---

## 10. 邀请

如果你在做 agent memory：你愿意把「谁批准的、凭什么、删得掉吗」做成默认吗？
欢迎拿我们的 `.mgpack` 格式、erasure proof 格式、三库划分去用；也欢迎吐槽。
（memory-gate，MIT；本文章与相关 spec：见仓库。）

*文中数字为 2026-12-26 本机实测；产品能力对比来自各项目公开文档，未做同数据集复测。*
