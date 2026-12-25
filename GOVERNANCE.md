# 多智能体变更治理规程（v0.38.6）

## 当前版本口径（2026-12-19 确立）

- **协议版本**（MCP 握手 `serverInfo.version`）：**0.33.0** —— 对应工具面/协议契约，对端客户端依赖，仅在协议或工具面变更时升级（记忆 #24 记录 0.32→0.33）。
- **内部功能版本**（MANIFEST / CONFIG_TEMPLATE / SKILL frontmatter）：**0.40.0** —— 治理工具、三库、审批密钥分离等内部迭代，由 mg_sync 管理。
- 二者是**不同维度**，不强制同步；引用版本时必须带前缀（协议 v0.33.0 / 内部 v0.40.0），禁止裸写"版本 0.39"。下方各章节标题中的历史版本号是当时快照，不修改。


适用：本机 WorkBuddy / DeepSeek Harness / Marvis 三方共享同一套记忆治理方案。
权威源（single source of truth）：`C:\Users\dengy\.workbuddy\skills\memory-gate\`。
权威配置：`C:\Users\dengy\.ai-memory-gate\data\policy.json`（三方共享）。

## 为什么需要这份规程

已发生的真实事件：
- Marvis 把 `policy.json` 从源文件同步到运行副本，并扩大了两项写权限；其他方最初并不知情。
- Marvis 把 `SKILL.md` 同步成完整版，扩散到三个副本，Marvis 用户误以为自己有 MCP 工具。
- `mg_cli.py` 只存在于运行目录，两个源副本都没有——下次按源部署会丢失。

根因：**没有一个权威清单 + 没有变更广播 + 每个智能体持有不同副本**。

## 三条规则

1. **单一权威源**：代码/技能的修改只在权威源目录进行。其他目录（Marvis custom、marvis-user、Harness bundle）是消费副本，不得就地修改后当作完成。
2. **变更必须登记**：任何修改后用 `mg_sync.py commit` 记录；它会自动重算哈希、写 `CHANGELOG.jsonl`、写 `BROADCASTS.jsonl`（带 title/summary 的哈希链广播）。广播**不注入召回正文**：`memory.search` 的回答里只有 `broadcasts.head_seq / head_chain_hash / latest`，看到 `head_seq` 大于自己的游标，再用 `memory.admin {"action":"broadcast_list","since":<last_seen_seq>}` 或 `mg_cli.py broadcast --since N` 读取正文。
3. **每次改动后校验**：任一方开始前运行 `mg_sync.py check`；出现 `SYNC_DRIFT` 就停下来查清是哪一方改了什么，不要覆盖别人的修改。

## 命令

```bash
MG="C:/Users/dengy/.workbuddy/skills/memory-gate/scripts/mg_sync.py"
python $MG init                                    # 首次/结构变化后重建清单
python $MG check                                   # 校验所有副本（退出码 1 = 漂移）
python $MG check --json                            # 机器可读
python $MG commit --note "改了什么、为什么"         # 登记变更 + 广播
python $MG status                                  # 当前版本/最后更新/记录数
python $MG log --tail                              # 只读查看变更广播（哈希链）
python $MG watch-optin --files GOVERNANCE.md,RELEASE_BOUNDARIES.md
python $MG require --consumer marvis-custom --files SKILL.md
```

## 消费副本的同步

`mg_sync.py` 只**检测**漂移，不自动覆盖（自动覆盖会抹掉别人的改动）。同步由人/智能体显式执行：
- Marvis：`copy <权威源>\SKILL.md → ~/.marvis/skills/custom/memory-gate/SKILL.md`（及 marvis-user 副本），然后 `mg_sync.py check` 应回到 `SYNC_OK`。
- Harness：bundle 只引用权威源里的 server 路径，不复制脚本；改 server 后新会话自动生效（需刷新 Web GUI）。

## 例外：策略文件是共享的

`policy.json` 位于 DATA_DIR，三方共用同一份，因此**它本身就是权威**。修改它后同样要 `commit`，`mg_sync` 会把它作为 `<shared>/policy.json` 记入清单。

## 与记忆库自身的关系

`commit` 会把变更写入 `BROADCASTS.jsonl`（哈希链、带 title/summary），不再用有 TTL 的 `memory.propose`——提案有 1 小时 TTL、需审批、检索不索引，用它做通知会静默过期。BROADCASTS 是只追加审计流，任一方 `log --tail` 可读。

---

## 历史变更（已结构化）

- 全量变更流水账 → [GOVERNANCE_CHANGELOG.md](GOVERNANCE_CHANGELOG.md)
- 标题索引（行号）→ [GOVERNANCE_INDEX.md](GOVERNANCE_INDEX.md)
- 新变更 **append 到 GOVERNANCE_CHANGELOG.md**；本文件只保留现行规则/流程/命令。

最近几条（详见 CHANGELOG）：

- Backlog ⑨ GOVERNANCE 结构化（2026-12-23 14:10）
- Backlog ⑧ 继续拆单体 mg_checkpoint.py（2026-12-23 14:00）
- Backlog ⑦ LLM 资源治理（2026-12-23 13:50）
- Backlog ⑥ 动态回归进 acceptance（2026-12-23 13:40）
- Backlog ⑤ 第二台旧库收口（host 侧准备，2026-12-23 13:25）
