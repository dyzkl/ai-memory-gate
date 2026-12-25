# START HERE — memory-gate 一页纸

**这是什么**：本机多智能体共享记忆服务。5 个客户端（workbuddy / marvis / harness / lobsterai / aipy）共用一个常驻网关和一个记忆库；写入走 propose→approve 闸门，所有变更可审计、可回滚。

## 30 秒开始

```
mg status                 # 一屏总览（build / gateway / llmguard / Ollama / 握手 / 记忆数 / 上次验收）
mg quickstart             # 5 项基础体检
mg search 治理             # 搜记忆
mg remember "要记的内容"    # 提一条记忆提案（需人工审批）
mg review                 # 看待审提案
```

## 常用 5 条（装 / 修 / 发 / 回滚）

```
mg install                       # 交互向导：Host A 或客户端、路由、shim、自启
mg doctor --fix                  # 一键修复（config / build / Ollama / guard / gateway）
mg release --note "说明"          # 发布一条龙（snapshot → docs_fix → maintain → selftest → acceptance → status）
mg backup list | restore <name>  # memory.db 在线备份（maintain 自动备份，保留 14 份）
mg checkpoint list | restore <name> --yes   # 代码+配置快照回滚
```

## 坏了找谁

1. `mg status` 看哪一行 FAIL（ISSUES 会给修复建议）
2. `mg doctor --fix` 自动修常见故障
3. 日志：`~/.ai-memory-gate/gateway.log`、`llm_guard.log`、`llm_guard.ollama.log`
4. 回滚：`mg checkpoint list` → `mg checkpoint restore <name> --yes` → `mg gateway stop && mg gateway start`
5. 机器侧 5 端校验：`python scripts/mg_verify_clients.py`（期望 CLIENTS_NEW_OK）

## 名词表（内部实现，不必第一天就懂）

| 名词 | 一句话 |
|---|---|
| `mg` | PATH 中的命令 shim（`%LOCALAPPDATA%\Microsoft\WindowsApps\mg.cmd`） |
| `launcher` | 客户端唯一入口 `scripts/mg_mcp_launcher.py`，所有端 mcp.json 只指它 |
| `ACCESS.json` / `access.json` | 路由模板 / 本机覆盖：mode=gateway（本机）或 ssh（第二台） |
| `gateway` | Host A 单常驻进程（127.0.0.1:8765），所有端共用一份 DB 与缓存 |
| `llm_guard` | 15s 探 Ollama，挂了自动拉起并 warm bge-m3 |
| `build_id` | 核心脚本内容哈希前 12 位，initialize / health / search 都自报 |
| `instructions` | MCP 2025-06-18 标准字段，连接即告诉 agent 怎么用参数 |
| `vault` | 字段级密封模式；本机默认 off（第二台旧库曾 v2 模式） |

## 其它文档什么时候看

- **改代码 / 维护**：`README.md`（命令与配置）、`SKILL.md`（工具参数）、`GOVERNANCE_CHANGELOG.md` + `GOVERNANCE_INDEX.md`（历史变更）
- **对外报成绩**：`evals/SCORECARD.md`（每个分数都标 metric_kind 与可比性）
- **第二台接入**：`review_tmp/second-machine-bootstrap-20261223.zip` + `review_tmp/第二台-旧库收口.py`
- **版本/发布边界**：`RELEASE_BOUNDARIES.md`、`UPGRADE.md`

## 三个用户向指标（只认这三个成败标准）

1. 新人从拿到安装包到 `mg status` 全绿 ≤ **5 分钟**
2. 常见故障 `mg doctor --fix` **一次修复率**
3. 一次代码变更从改完到可发布 ≤ **2 条命令**（`mg release`）

> 长期协议跟踪：当前 MCP 协商 `2025-06-18`；[2026-07-28 无状态规范](https://modelcontextprotocol.io/specification/2026-07-28/changelog)已在 initialize/result 预置 `_meta.serverInfo`，待客户端生态切换后再迁移。
