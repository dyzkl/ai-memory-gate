# 工具与动作速查

六个常驻工具（MCP）：`memory.propose`、`memory.approve`、`memory.search`、`health.check`、`handoff.get`、`memory.admin`。
其余全部收敛在 `memory.admin(action=...)` 下，共 140 个动作。**完整清单与逐字段语义见 `full-manual.md`**，这里只列常用的。

## memory.propose

必填 `target`、`content`、`source`。可选：

| 参数 | 作用 |
|---|---|
| `reason` | 为什么现在要记 |
| `evidence` | 证据引用（文件、链接、对话 id） |
| `require_evidence` | 没有证据就拒绝写入 |
| `corrects` | 修正某条旧记忆（关掉旧版本有效期，不删行） |
| `claimant` | 说话的人不是用户时（转成 `third_party_claim`，默认不召回） |
| `sensitivity` | `public / internal / confidential / restricted`，向上继承 |
| `provenance` | `verbatim / summarised / extracted / derived / asserted`；`extracted` 必须给 `extractor` |
| `reconfirm` | 同目标同一事实重复提交时只加计数，不新增行 |
| `kind` / `trigger` / `action` | 结构化记忆（规则/触发/动作） |
| `quorum` | 需要多方背书的写入 |

正文过长或多行会返回 `E_NOT_ATOMIC`——一条记忆只装一件事。

## memory.approve

必填 `proposal_id`。受保护目标要 `acknowledge_protected=true`；来源不可信要 `acknowledge_untrusted=true`；疑似注入要按提示带 `acknowledge_suspicious=true`。提案一次性，批过就失效。

## memory.search

必填 `query`、`session`。常用可选：

| 参数 | 作用 |
|---|---|
| `limit` | 默认 5，上限 50 |
| `states` | 指定召回档位（默认 `ACTIVE,UNVERIFIED`） |
| `detail` | `index / full / audit` |
| `valid_at` / `tx_at` | 双时态：那时候它认为什么、那时候我知道什么 |
| `include_claims` | 把第三方声明一并召回 |
| `token_budget` / `time_budget_ms` | 召回预算，超出的行会被丢并计数 |
| `merged_branches` | 合并指定分支的检索 |
| `caller` / `on_behalf_of` | 谁在替谁问；记进台账，回显 `authenticated: false` |

返回里值得看的字段：`hits[].recall_state`、`hits[].taint`、`integrity`（八项结构信号 + `REVIEW/CLEAN`）、`match_mode`（`fts5_trigram` / `substring_fallback` / `blind_index_exact_token`）、`abstain_reasons`、`budget`。

## health.check

看 `issues[]` 与 `summary`。常见 issue 类型：`L0_OVERFLOW`、`MD_MISSING`、`INDEX_MISSING`、`COLD_ENTRY`、`CONTRADICTION`、`ORPHAN_MARKDOWN`、`DANGLING_DERIVED_FROM`、`TOOLFACE_PIN_MISMATCH`。

## handoff.get

必填 `session`（同 `memory.search`）。`reason=post_compaction` 用于上下文被压缩后重取。返回四步启动清单 + 决策日志 + 当前状态。

## memory.admin 常用动作

**写入与生命周期**：`reject`、`touch`、`pin`、`tier_recompute`、`revalidate`、`dedup` 相关、`state_list`
**删除与证明**：`forget`（`mode=hard|soft`，支持 `dry_run`）、`forget_verify`、`vault_shred`、`vault_try_decrypt`
**审计与链**：`audit`、`chain_verify`（三值 `valid/bounded/broken`）、`chain_anchor`、`merkle_receipt`、`merkle_verify`、`why`、`decision_log`
**加密与索引**：`vault_status`、`vault_encrypt`、`vault_index`、`vault_shred`、`gram_index`（补 2-gram 索引，先 `dry_run`）
**时间**：`tsa_anchor`、`tsa_verify`、`timestamp_attach`、`timestamp_list`
**策略与身份**：`policy_status`、`policy_show`、`resource_policy_check`、`skill_pin`、`skill_verify`、`server_attest`、`server_verify`、`supply_chain`
**导出与互操作**：`export`、`import`、`dossier`、`evidence_pack`、`evidence_export`、`transparency_export`、`transparency_publish`、`receipt_cose`、`receipt_checkpoint_*`、`interop_map`、`scitt_registration`
**冲突与撤回**：`retract`、`arbitrate`、`challenge`、`corroborate`、`reinstate`
**体检与指标**：`metrics`、`quality_report`、`drift_check`、`compliance_report`、`seal_verify`

## 离线验证器（不需要服务器）

`scripts/verify_offline.py` 是独立脚本，任何人都能跑，用来验我们发出去的证据：

```bash
python scripts/verify_offline.py proof  <proof.json> <public_key_hex>
python scripts/verify_offline.py evidence <evidence.json> [witness_pins.json] [ca.pem]
python scripts/verify_offline.py note   <checkpoint.note> [witness_pins.json]
python scripts/verify_offline.py tiles  <tiles_dir> [checkpoint.note]
python scripts/verify_offline.py bundle <package.zip> [log_key_hex]
python scripts/verify_offline.py self-test
```

判读要点：`NOTE_UNVERIFIED` 表示"签名字节对得上，但没有可比的 pin"，**不等于伪造**；`TILES_OK` 才会打印重建出的 root，和对方手上的 root 一致才算同一条日志。
