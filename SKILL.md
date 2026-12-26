---
name: memory-gate
display_name: 记忆治理闸门
display_name_en: Memory Gate
description: "多智能体共享记忆（对话库 + 知识库 + 记忆库）：多个 AI agent 共用的本机长期记忆——conversation.search 搜对话原话、knowledge.search 搜知识/claim/tag、memory.search 搜可治理的记忆，还有 handoff 交接与 memory.propose/approve 写入闸门；写入可审批、来源可追溯、擦除可验证。当用户要求「搜索对话/知识/记忆」「恢复上次进度/交接」「把这条记入长期记忆」「这条别再用了」「治理我的记忆/知识库」「审计记忆变更」时使用。零依赖、不联网、不用大模型，数据只在本机。"
description_zh: 多智能体共享记忆（三库）：对话库（conversation.search）+ 知识库（knowledge.search：L1/L2/L3）+ 记忆库（memory.search：可治理、状态分档）。四方 agent 共用；写入走提案—审批闸门，来源可追、擦除带签名证明、审计链可验。全部本机运行，无 API Key、无网络请求、无第三方依赖。
description_en: "Multi-agent shared memory (three stores): conversation.search for raw dialogue, knowledge.search for L1 items / L2 claims / L3 tags, memory.search for governed memories - plus handoff.get and a propose/approve write gate, traceable sources and verifiable erasure. Runs entirely on this machine - no API keys, no network calls, no third-party packages."
examples_zh:
  - "把「我偏好中文回答，代码注释用英文」记进长期记忆，以后每次会话都自动带上"
  - "上次做到哪一步了？给我一份交接简报，我接着干"
  - "我上周是不是说过用 SQLite 不用 Postgres？把原话和当时的来源找出来"
  - "把关于那个客户的那条记忆彻底删掉，并且给我一份能给别人看的擦除证明"
  - "审计一下最近这些记忆写入，看看有没有人绕过审批直接写"
examples_en:
  - "Remember that I prefer Chinese replies with English code comments, and recall it in every session"
  - "Where did we leave off? Give me a handoff brief so I can continue"
  - "Did I say last week to use SQLite rather than Postgres? Show the original wording and its source"
  - "Delete that memory about the client for good, and give me an erasure proof I can show someone else"
  - "Audit recent memory writes and tell me whether anything bypassed approval"
version: 0.40.1
author: ai-memory-governance contributors
allowed-tools: mcp__ai-memory-gate__memory.propose, mcp__ai-memory-gate__memory.approve, mcp__ai-memory-gate__memory.search, mcp__ai-memory-gate__health.check, mcp__ai-memory-gate__handoff.get, mcp__ai-memory-gate__memory.admin
agent_created: true
---
> 版本口径：协议 v0.33.0（MCP 握手）/ 内部功能 v0.40.1（MANIFEST/SKILL）。详见 GOVERNANCE.md「当前版本口径」。

# 记忆治理闸门（Memory Gate）

给 AI 一个**可以被审计的**长期记忆：不是"把话存进向量库"，而是**每次写入都留提案、每次删除都给证明、每次召回都说清这条为什么可信**。

全部在本机运行：SQLite + Markdown 落盘，零第三方依赖，不联网，不调用任何大模型。

## 一、先把它接上（只有一步）

本技能自带 MCP 服务器。技能包本身不会自动注册 MCP，需要跑一次安装脚本：

```bash
python <技能安装目录>/scripts/install_mcp.py
```

它会做三件事，并在改动前备份 `~/.workbuddy/mcp.json`：

1. 在 `mcpServers` 里加一条 `ai-memory-gate`（stdio、当前 Python 解释器、指向本包的 `scripts/memory_gate_server.py`）；
2. 数据目录默认放 `~/.ai-memory-gate/data`（**不放在技能目录里**，否则升级技能会连数据一起换掉）；
3. 打印需要手动确认的那一步。

然后：打开 WorkBuddy 的**连接器管理页**，在右上角"自定义连接器"里对 `ai-memory-gate` 点**信任**；新建一个会话，六个工具才会出现。

安装脚本可先看后写：`python <技能安装目录>/scripts/install_mcp.py --dry-run`。

已有配置不会被覆盖：脚本发现 `ai-memory-gate` 已存在时，只报告两者的差异，不动你的旧配置（要用新路径加 `--force`）。

## 二、六个工具，就六个

| 工具 | 什么时候用 | 关键参数 |
|---|---|---|
| `memory.propose` | 想把某件事记下来 | `target`（主题路径，如 `user/pref/theme`）、`content`、`source` |
| `memory.approve` | 人确认后才真正落盘 | `proposal_id`；受保护内容要 `acknowledge_protected` |
| `memory.search` | 需要回忆 | `query`、`session`（必填，见下） |
| `handoff.get` | 上下文被压缩 / 换会话接手 | `session`（必填）、`reason=post_compaction` |
| `health.check` | 定期体检、怀疑索引坏了 | 无 |
| `memory.admin` | 其余一切低频操作，按 `action` 分派 | 见 `references/tools.md` |

`health.check` 的返回里有三个先看的结论位：

- `embed`：向量检索是否可用，给出 `status / dim / ms / degraded`。Ollama 或 `bge-m3` 不在线时 `status=DOWN` 并追加 `EMBED_UNAVAILABLE`，检索自动降级走关键词路径——**降级不报错，要自己看这个字段**。
- `policy_status`：审批策略当前档位。`require_external_approval` / `require_distinct_approval_key` / `approval_key_separated` / `key_id` 四个字段说明"是否强制使用独立审批密钥"，正式使用时应三项全 `true`。
- `issues`：按 `code` 分类型，不是一串无差别报错。`ORPHAN_APPROVAL` 指审批记录引用了已不存在的提案，`ORPHAN_APPROVAL_MEMORY` 指引用了已不存在的记忆条目。这类历史残留被**持续检出而非静默清理**，属已知基线；判断"有没有新问题"要看 issue 集合的增量，不是总数。

`session` 不是凭据，它只是**给这次对话起个名字**，用来把这次检索记进注入台账，例如 `session="workbuddy-1"`。不传会得到 `E_SESSION_REQUIRED`。

两个可选参数说明"谁在替谁问"：`caller`（调用方）与 `on_behalf_of`（代理谁）。两者都会记进台账并回显，但都带 `authenticated: false`——**记下的是声称，不是证明**。

两个汉字的词（"深色""主题"）走 2-gram 倒排索引，快；单字查询走扫描，慢但同样正确；`match_mode.mode` 会说清是哪一条。

### memory.search 的高级可选参数（全部 opt-in，默认关闭）

| 参数 | 用途 | 怎么用 / 返回什么 |
|---|---|---|
| `llm_expand` | 抽象措辞 / 多跳问句：让 LLM 看取回的候选并挑相关条目重排 | `memory.search(query=..., session=..., llm_expand=True)`；内部取 40 条候选，qwen3-8b-16k 挑最多 8 个相关 ID 重排后截回 `limit`。失败/超时静默回退原排序（LoCoMo anyhit@10 .623→.734） |
| `llm_synthesize` | 跨条聚合（集体压缩）：把 top hits 合成一句直接答案 | 返回结果多一个 `synthesis` 字段（字符串；无答案/超时为 `null`，hits 不变、不拒答）。C6 语义正确 .431→.905 |
| `role` | 按"发言角色"过滤可见记忆（如 `role="Backend"`） | 只保留 content 以 `role:` 开头或 target 含 `/role/` 的条目；`match_mode.role_filter` 记录 before/after。是可见性过滤，不是鉴权 |

注意：

- 三者都可省略；不传就是原来的检索，无额外 LLM 调用。
- 开启前两个需要本机 Ollama 的 `qwen3-8b-16k`（首次冷加载约 8–12s；模型被抢占时会慢）。普通精确查词不需要开。
- 环境的全局开关：`MEMORY_GATE_LLM_EXPAND=1` 等价于每次传 `llm_expand=True`。
- `role` 是调用方自报的过滤条件，不是权限边界；写权限仍由 policy + propose→approve 闸门管。
- 新参数要生效，客户端得拿到新的 `tools/list` schema：**重启 / 重连 MCP 会话**后才会看到。

## 三、四条硬规则（这个技能的价值都在这里）

1. **写不进去，除非有人批。** 所有写入先成为提案，`memory.approve` 才落盘。提案绑定正文哈希、库状态摘要、TTL 和一次性使用——过期的、被改过的提案批不了。
2. **受保护文件要显式确认。** 涉及 `AGENTS.md`、`SKILL.md`、`mcp.json` 这类会改变 Agent 自身行为的目标，必须带 `acknowledge_protected=true`，否则拒绝。
3. **删掉要给证明。** `memory.admin(action="forget", mode="hard")` 会清掉六层并留墓碑，`forget_verify` 给出别人拿公钥就能验的擦除证明。
4. **召回是有档位的。** 命中带 `ACTIVE / UNVERIFIED / STALE / DISPUTED / SUPERSEDED` 之一，默认只给前两档，其余**计数并按名字扣下**，不静默丢弃。

## 四、标准动作

**记住一件事**

1. `memory.propose(target="user/pref/lang", content="偏好中文回答，代码注释用英文", source="user-stated")`
2. 拿到 `proposal_id`，向用户复述一句"要记的是这个"，得到确认
3. `memory.approve(proposal_id=...)`

**回忆一件事**

1. `memory.search(query="回话语言偏好", session="当前会话名")`
2. 命中里看 `recall_state` 与 `taint`：`UNVERIFIED` 的可以说，但要带上"这条没被证据验证过"
3. 结果为空时读 `match_mode` 与 `abstain_reasons`——**是"没记过"还是"没匹配上"，这两件事不一样**

**交接**

用户说"接着上次"、或上下文被压缩后，先 `handoff.get`，再决定要不要 `memory.search` 补充细节。

**删除**

`memory.admin(action="forget", memory_id=..., mode="hard")` → `forget_verify` → 把证明交给用户。**删除前必须让用户明确说清是哪一条。**

## 五、新人最常撞的四个错误（都不是故障）

| 看到的 | 原因 | 怎么办 |
|---|---|---|
| `E_SESSION_REQUIRED` | `memory.search` 需要 `query` 和 `session` 两个参数 | 补 `session="任意短名字"` |
| `E_BLIND_INDEX_MIN_TOKEN` | 开了字段级加密，匹配走精确 token 盲索引，两个字的词从来没被索引过 | 查询用 3 字以上，或关掉 vault 再搜 |
| `E_VAULT_KEY_REQUIRED` | 库里有加密行，但环境里没有 `MEMORY_GATE_VAULT_KEY` | 提供封库时用的那把钥匙；**闸门宁可拒绝，也不会只答半个库** |
| `verdict: "indeterminate"` | 没有 `policy.json`，什么都没被检查过，宽松默认值答的 | 写一份策略文件（`references/policy.md`） |

## 六、什么时候不要用它

- **不要当向量库用。** 它不做语义相似度检索，只做词面匹配 + 状态分级。要"意思相近"请用别的工具。
- **不要指望它证明内容为真。** 它证明"这条是谁、什么时候、以什么方式写进来的"，不证明写的是事实。
- **不要拿它存密钥。** 库默认不加密；开着 vault 也只是"删得掉"，不是保险箱。
- **单机之外的副本它管不着。** 擦除证明只覆盖这个库；系统快照、云同步、外部备份要另外销毁。

## 七、需要更深的东西时

| 想知道 | 看这里 |
|---|---|
| 140 个 `memory.admin` 动作、逐字段语义 | `references/tools.md` |
| 为什么会这样设计、每条规则的来由 | `references/full-manual.md` |
| 所有"做不到/不证明"的边界，逐条 | `references/boundaries.md` |
| 出错的完整清单与处置 | `references/failure-modes.md` |
| 见证人怎么从"机制跑通"走到"真的有人独立见证" | `references/witness.md` |
| 离线验证器怎么用（无服务器也能验） | `references/tools.md` 末节 |

## 八、数据在哪、怎么退出

- 数据目录：`~/.ai-memory-gate/data`（`MEMORY_GATE_DATA_DIR` 可改）
- 卸载：删掉 `~/.workbuddy/mcp.json` 里那条 `ai-memory-gate`，再删数据目录即可；技能目录可整个删除
- **不想留痕**：先对每条 `memory.admin(action="forget", mode="hard")`，再删目录；只删目录不会留下"删过"的证明
