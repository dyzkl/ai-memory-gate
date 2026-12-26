# ai-memory-gate — 多智能体共享记忆（对话库 + 知识库 + 记忆库）

[![ci](https://github.com/dyzkl/ai-memory-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/dyzkl/ai-memory-gate/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/dyzkl/ai-memory-gate)](https://github.com/dyzkl/ai-memory-gate/releases)
[![license: MIT](https://img.shields.io/github/license/dyzkl/ai-memory-gate)](LICENSE)


> **第一次来？先看 [START_HERE.md](START_HERE.md)（一页纸）**。

**多智能体共享记忆**：多个 AI agent 在本机共用一个长期记忆系统，包含三个库：

| 层 | 文件 | 内容 |
|---|---|---|
| 对话库（原料） | `~/.conv-db/conversation.db` | 272,621 events / 3,164 sessions / 5 sources（hns-dsh/mrv-main/wb-projects/lob-dsh/kollab-main） |
| 知识库（加工·可重建派生） | `~/.conv-db/knowledge.db` | L1 71,457 items · L2 644 claims · item_tag 486 行（7 distinct tags） · item_evidence 137,401 |
| 记忆库（可信·唯一写主） | `~/.ai-memory-gate/data/memory.db` | 415 条治理记忆（373 live） · 提案/审批 · 4 擦除 · 注入 ledger |

> **三库信任梯度 / 两真一派生**：对话库=不可重建原料（2.2GB，备份）、记忆库=权威真相（10.7MB，唯一写主，备份）、知识库=可由 `mg store rebuild` 从对话库重建的派生层（368MB）。
> 查事实 → 记忆库；找证据 → 知识库；要逐字原话 → 对话库。详见 [skills/memory-gate/SKILL.md](skills/memory-gate/SKILL.md)。
> 数字来源：`python scripts/mg_store.py status`（`mg_docs_check.py` 自动校验本行 `AUTO_STORE_NUMBERS`）。

AUTO_STORE_NUMBERS: events=278028 sessions=3178 items=149325 claims=660 evidence=139137

**9 个 MCP 工具**（任何 MCP client 可挂）：

- 读：`memory.search`（混合检索 + 状态分级）、`conversation.search`、`knowledge.search`（search / claim_search / claim_get / tag_search / get）
- 写：`memory.propose` → `memory.approve`（提案→审批闸门）
- 其它：`handoff.get`（交接简报）、`health.check`、`memory.admin`（140 actions，core 19）、`archive.status`

另外：`memory.search` 默认隐藏 auto_session 行（`include_auto_session=true` 才可见）；`project` 维度过滤（传了才过滤）。

## 30 秒上手（先记住这一条命令：`mg`）

```
mg status                 # 一屏总览：build / gateway / llmguard / Ollama / 握手 / 记忆数 / 上次验收
mg search 治理             # 搜记忆（recall 的别名）
mg remember "..."          # 提一条记忆提案（需人工审批）
mg review                  # 待审提案
mg doctor                  # 环境体检
mg doctor --fix            # 一键修复（config/ollama/guard/gateway/build）
mg release --note "..."    # 一条龙发布（snapshot→docs_fix→selftest→maintain→acceptance→重启 gateway→status）
```

`mg` 是装在 `%LOCALAPPDATA%\Microsoft\WindowsApps\mg.cmd` 的 shim（也提供 `pyproject` 的 `mg` console script），
任意目录可直接用；`mg status --json` 给机器读，`mg status --watch` 自动刷新。

### 常驻、备份与回滚（Phase1）

**两真一派生备份已落地**：
- 热备（每次 maintain 自动）：`mg backup create|list|restore <name>` → `~/.ai-memory-gate/backups/`（memory.db 在线备份 + policy.json，保留 14 份）
- **冷备（P0）**：`mg backup cold|cold-list|cold-status|all` → `~/.ai-memory-gate/backups-cold/`（conversation.db 2.2GB 原料 sqlite 在线备份，PRAGMA integrity_check + sha256 + META，独立保留 4 份，临时目录+原子重命名）；`mg status` 报 `raw_bak OK age=N days`，`mg evolve` 在缺失/超过 7 天时告警

```
mg service install         # 登录自启 gateway（HKCU Run，无需管理员；自动 ensure llm_guard）
mg service status|uninstall
mg backup create|list|restore <name>     # memory.db 在线备份（每次 maintain 自动备份，保留最近 14 份）
mg checkpoint create|list|restore <name> --yes   # 打包 TRACKED + 配置做版本快照
mg identity init|issue|verify|status     # Kollab agent@device 可信身份令牌
python scripts/mg_crystal_bridge.py scan|propose|status   # Kollab Dreaming -> propose-only 候选管道（不自动 approve）
mg hub enrol|token|status|verify|switch-back # Kollab Hub 控制面 + 可信身份（fail-closed）
mg plugins list|enable|disable        # 可选插件开关（R2 插件化）
mg http start|stop|status|probe       # MCP 2026-07-28 无状态 HTTP 可选入口（R5）
```

### MCP 2026-07-28 无状态 HTTP 可选入口（R5）

- `scripts/mg_http.py` 在 `127.0.0.1:8766` 实现无状态 `POST /mcp`（`MCP-Protocol-Version` / `Mcp-Method` / `Mcp-Name` 头、`server/discover`、可缓存 `tools/list`），后端为常驻单 worker + 全局锁；与现有 TCP gateway(8765) **并存**，不删任何现有能力。
- 有界并发：`MG_HTTP_MAX_CONCURRENCY`（默认 50）+ `MG_HTTP_QUEUE_TIMEOUT`（默认 30s），超出请求排队等待、超时返回 `429 E_CONCURRENCY_LIMIT`；后端为常驻单 worker + 全局锁。
- 仅绑定回环、无鉴权，**不要暴露到公网/LAN**；验收与 5 端仍走 stdio launcher。
- 迁移门槛见 `review_tmp/R5-未来态-20261224.md`。

### 治理中间件（R6-B1，可选零侵入层）

- `mg middleware start|stop|status|probe [--port 8767 --downstream <any MCP HTTP /mcp>]`：对齐 [AAIF《Governance as Infrastructure》](https://aaif.io/blog/governance-as-infrastructure-what-the-mcp-2026-07-28-migration-actually-demands-of-permissions-a) 的 per-request 身份、SEP-2243 头一致性、SEP-414 W3C Trace Context、边缘只读默认 deny 白名单、独立哈希链审计（`middleware_audit.jsonl`）。
- 可插在**任意** MCP 2026-07-28 HTTP server 前（我们 / Kollab / Mem0 / Zep），不修改下游；按需启动，**不进自启**，保持日常单守护。
- `python scripts/mg_eval_middleware.py` 7/7 验证（含 mock 下游无关性证明）。

### 自演进闭环（R7）

- `mg evolve scan` 只读扫描四层：L1 运行时漂移（重复守护/state 漂移/审计链）· L2 契约完整性（MANIFEST 结构/py-modules/末行契约）· L3 复杂度棘轮（TRACKED/脚本/行数/常驻/代码行÷记忆，基线 `~/.ai-memory-gate/evolution_baseline.json`）· L4 外部信号采集（`mg evolve signal --url ... | --offline --name ... --text ...` → `research/signals/`）。
- 结构化 Finding/Proposal 写入 `research/selfcheck/latest.json` 与 `evolution_proposals.jsonl`（带 evidence/metric_kind/severity/expected_gain/risk/rollback），**只读、不自动改核心**；已挂在 `mg release` 末尾，每次发布自动产出「下次该优化什么」。

### 插件（R2）

核心之外的 Kollab 集成与守护都在 `plugins/`，可按需装卸（默认启用）：
`kollab-identity`（agent@device 令牌）· `kollab-dreaming`（crystallized → propose-only 桥）· `kollab-hub`（Hub 控制面）· `llm-guard`（Ollama 看门狗）。
每个插件有 `plugin.json`（id/version/entry/description）；`mg plugins disable <id>` 后对应命令会优雅报 `E_PLUGIN: plugin disabled`，核心不受影响。

### Kollab Hub 控制面（建议 D 稳妥档）

- 控制面由 Kollab Hub 提供 `agent@device` 身份与授权（`mg identity` HMAC 令牌，见建议 C）；数据面仍走 Host A gateway（单写主）。
- `mg hub enrol --identity <agent@device> --agent <policy-agent>` → 写 `hub_enrol.json` + `access.json` 的 `hub_control=kollab` + 短时令牌；launcher 自动为每次 `tools/call` 注入令牌，**令牌缺失/失效即 fail-closed，绝不回退本地旧库**。
- `mg hub verify` 端到端验证 `caller.authenticated=true / source=kollab-hub`；`mg hub switch-back` 回滚。
- 第二台切换脚本：`review_tmp/第二台-切Kollab控制面.ps1`（数据面仍需可达 Host A gateway；激进档全程 Hub 路由留待后续）。

### 经典上手（CLI 完整用法）

### 运维入口（R3 合并）

- 运维实现收回 `scripts/mgops/` 包（status / doctor / release / backup / snapshot 五模块），对外仍只有 `mg status | doctor | release | backup | checkpoint` 五个命令，统一由 `mg_ops.py` 分发。
- **唯一安装入口 = `install.ps1`**：`-Mode host|client|upgrade|uninstall|status`（默认 `auto`：已装→status，未装→host）。
  `install.cmd` 保留为指向 install.ps1 的薄代理，不再承载逻辑。
- **标准打包（R6-C）**：`mg package check` 校验 pyproject/entry_point/MCPB 完整性；`mg package bundle` 生成 `dist/ai-memory-gate-0.40.0.mcpb`（[MCPB 0.3](https://github.com/modelcontextprotocol/mcpb/blob/d66d732877559cc1bb2f3621803cfa7d04c3af7c/MANIFEST.md) 标准 zip，含 `manifest.json` + `server/` + `plugins/` + `skills/` + 配置）；PyPI/uvx 走 `pyproject.toml`（`uvx ai-memory-gate` / `uv build` 已验证），`install.ps1` 收敛为薄包装（先 `mg_pack.py check` 再调 `mg.py`）。

### 归档与评测资产（R4）

- 历史文档与一次性实验脚本在 `archive/{docs,experiments}/`，评测运行器在 `research/evals/`；
  两者**不进入 TRACKED、不参与核心运行、不随 install 分发**，仅留档可查证。
- 根文档收敛为 6 个：README / START_HERE / GOVERNANCE / GOVERNANCE_CHANGELOG / AGENTS / SKILL。
  Agent 指南在 `skills/memory-gate/SKILL.md`。

```
# 1) 安装（当前是 editable；可 pip/uv 装）
uv pip install -e .

# 2) 体检 / onboard（只读）
memory-gate onboard     # 或 python scripts/mg.py onboard

# 3) 用法（MCP 客户端里就调 9 个工具；CLI 也有）
python scripts/mg.py quickstart     # 5 项体检
python scripts/mg.py recall "治理"   # 搜记忆
python scripts/mg.py review         # 待审提案
python scripts/mg.py maintain --note "..."   # 提交+广播+同步
```

（`memory-gate` 是 pyproject 的 console script → `mg:main`。若本机 App Control 拦了 venv 的 .exe，
用 `python scripts/mg.py ...` 或 `python -c "import mg,sys; sys.argv=['memory-gate','onboard']; mg.main()"`。）

## 三库怎么建（build）

```
python scripts/mg_build.py l1 --limit 500      # conversation.db → knowledge.db (L1 items)
python scripts/mg_build.py l2 --limit 200      # L1 结论句 → knowledge_claim 候选 (pending_review)
python scripts/mg_build.py l3                  # accepted claims → item_tag 主题
python scripts/mg_build.py stats
```
`l2` 产出的是**候选**：status=pending_review / review_status=needs_review / confidence=derived
（不自动 accepted；复核后才算证据）。对话库的导入由 connectors（4 来源）负责（见 `connectors/README.md`）。

## 质量与安全（治理是这层的质量属性，不是它的边界）

- 写入走 **提案 → 审批闸门**（第二密钥、`E_SELF_APPROVAL`、`E_STATE_DRIFT`…）；`auto_session` 层（默认隐藏/可回滚/写链）是自动沉淀。
- **21 条哈希链** + `verify_offline.py store` 离线验证。
- **可验证擦除**（六层 + Ed25519 证明 + boundary）；派生库残留用 `mg_erase_derived.py list` 查。
- 信任状态机：`evidence_verified`（ACTIVE 的唯一条件）→ 38 条全 UNVERIFIED（有意设计，见 GOVERNANCE）。
- 防指令污染：`mg_sanitize.py`（旧 task/assignment/reminder 不进记忆）。
- 项目维度：`session/knowledge_item/knowledge_claim/memories.project` + 三个 search 的 `project=` 过滤（可选，非强制隔离）。

## 文档

- `SKILL.md` — Agent Skill（三库定位、示例）
- `GOVERNANCE.md` — 治理规程（71 行，最新口径）
- `RELEASE_BOUNDARIES.md` — 边界话术
- `HOOKS.md` — 7 个钩子点（对三库流水线）
- `connectors/README.md` — 对话源 connector 规范
- `TOOLFACE_CONTRACT.json` — 9 工具 schema 冻结（v1）
- `server.json` — MCP 目录元数据

## 版本

协议 v0.33.0（MCP 握手）/ 内部 v0.40.0。

## 统一访问入口（Phase6 P1）

所有客户端（workbuddy / marvis / harness / lobsterai / aipy）的 `ai-memory-gate` MCP 条目只指向一个稳定命令：

```
python <skill>\scripts\mg_mcp_launcher.py
```

接入方式集中在路由文件，不再写进各客户端配置：

- `ACCESS.json`（本文件在 skill 根，是模板/默认，`mode: local | ssh | gateway`）
- 机器级覆盖：`~/.ai-memory-gate/access.json`（或 `MEMORY_GATE_ACCESS_FILE` 指向的文件）

切换接入（只改路由，不用动各端 mcp.json）：

```
python scripts/mg.py access status
python scripts/mg.py access local
python scripts/mg.py access ssh            # 第二台：走 ssh -> Host A 的 mg_ssh_serve.cmd
python scripts/mg.py access gateway        # Host A 本机：走常驻 daemon（127.0.0.1:8765）
python scripts/mg_mcp_launcher.py --check  # 查看当前生效路由
```

`local` 模式的环境变量来自 `CLIENT_ENV.json`；`ssh` 模式走 `ssh <host> <remote_cmd>`（Host A `mg_ssh_serve.cmd`）。
改完路由需重启客户端（MCP 进程）生效；`mg.py doctor` / `mg_verify_clients.py` 可验证。

### 常驻网关 daemon（mode=gateway）

- `python scripts/mg_gateway.py serve|start|status|stop`（也可 `mg.py gateway start|status|stop`）。
- Host A 单进程：127.0.0.1:8765（ThreadingTCPServer + 全局锁串行 `memory_gate_server.handle`，一份 DB 连接/缓存）。
- `access.json` 的 `"gateway": {"host":"127.0.0.1","port":8765,"autostart":true}`；launcher 连接失败会自动 start。
- state: `~/.ai-memory-gate/gateway.json`；log: `~/.ai-memory-gate/gateway.log`。
- 改核心代码后需 `mg.py gateway stop` 再 `start` 才能让 daemon 载入新 build（build_id 会变）。

### 版本自报（build_id）

- `initialize` 的 `serverInfo.build_id`、`health.check` 与 `memory.search` 的返回都带 `build_id`（由核心脚本内容 sha256 前 12 位推导）。
- `mg_verify_clients.py` 会计算 expected build 并逐端断言；`mg.py doctor` 显示 skill/runtime build_id，不一致会 fail。

### 连接绑定身份（ssh 桥）

- ssh 桥 `mg_ssh_serve.cmd` 设置 `MEMORY_GATE_BOUND_AGENT=remote-DYZ`；服务器看到该 env 后，强制把调用方自报的 `agent` / `proposed_by` / `approved_by` 覆盖为 bound 身份（不可冒用 workbuddy 等），并在成功响应里返回 `agent_binding: {bound, claimed, enforced: true}`。
- 本机 local 模式没有该 env → 行为照旧。

## 动态回归（Backlog ⑥）

`python scripts/mg_acceptance.py` 现在 12 项，含 4 项动态检查：

- `clients-dyn` → `mg_verify_clients.py`（5 端 schema 握手 → CLIENTS_NEW_OK）
- `eval-contract` → `mg_eval_judge.py`（口径回归）
- `eval-thresholds` → `mg_eval_gate.py`（读取 review_tmp 的最终结果：locomo_hit10≥.70 / longmem_hit10≥.90 / collabmem_ok≥.80 / c6_base_cov≥.90）
- `latency100k` → `mg_latency_gate.py`（100k 数据 10 query：p50≤1200ms, p95≤2000ms）

## LLM 看门狗（Backlog ⑦）

```
python scripts/mg.py llmguard status
python scripts/mg.py llmguard start      # 后台 watchdog（15s 一次）
python scripts/mg.py llmguard stop
python scripts/mg.py llmguard once       # 检查一次，down 则拉起 + warm
```

- 每 15s 探 `http://127.0.0.1:11434/api/tags`；挂了自动 `ollama serve`（detached）并 warm `bge-m3`。
- 状态 `~/.ai-memory-gate/llm_guard.json`；日志 `llm_guard.log` / `llm_guard.ollama.log`。
- `mg.py gateway start` 成功后会自动 ensure guard。`ACCESS.json` → `llm_guard: {interval_sec, warm_bge, warm_qwen}`。
