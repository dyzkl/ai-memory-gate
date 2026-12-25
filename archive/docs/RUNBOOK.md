# RUNBOOK — 单机多智能体 + 三库共享记忆（2026-12-20）

## 前提 / 组件

- Kollab 0.33.0：`C:\Users\dengy\.kollab-venv314`（Python 3.14.7）
- Ollama 0.40.22（GPU）；模型 **qwen3-8b-16k**（num_ctx 16384，100% GPU）；Kollab `active_profile=ollama`
- memory-gate runtime：`~/.ai-memory-gate/runtime`（客户端指向）；源：`~/.workbuddy/skills/memory-gate`
- 三库：`~/.ai-memory-gate/data/memory.db` · `~/.conv-db/conversation.db` · `~/.conv-db/knowledge.db`
- prompt：`~/.kollab/memory-gate-prompts/kollab_system_prompt_memory_v2.md`
- wrapper：`~/.kollab/memory-gate-prompts/kollab-mg.cmd`（solo）

## 两种模式（切换：`python scripts/mg_kollab_mode.py status|solo|multi`）

### solo（S1）— 单 agent 干活

```
python scripts/mg_kollab_mode.py solo
kollab-mg.cmd -p "<任务>" --max-turns 8 --timeout 300s
```
- tools 11（file-*, terminal*, git, mcp, mcp-tool）；hub.enabled=False；wrapper 设 `KOLLAB_HUB_DISABLED=1` + `--system-prompt v2`
- 任务：file-read → file-append → terminal → **memory.search 放最后**（v2 prompt：拿到结果后不许再调工具）
- memory.search 参数要全：`query, limit, session`（缺 session → E_SESSION_REQUIRED）
- 用户 prompt 里**别用双引号**（PowerShell 会拆参数）

### multi（S2）— 多 agent 协同

```
python scripts/mg_kollab_mode.py multi
kollab --as coder -d
kollab --as reviewer -d
kollab --hub status
kollab --hub msg reviewer "Please reply ACK"
kollab --hub capture coder 200        # 分页：... next_cursor=N → --cursor N
kollab --hub stop all
```
- tools 28（+hub-*/task-*/state-update/lane-*）；hub.enabled=True；**不要设** KOLLAB_HUB_DISABLED
- 必须 **detached**（`-d`）才登记 presence；`-p` pipe 模式不登记
- 任务账本：`hub-queue` → slot id + **card id** → `hub-work` → `hub-claim(claim_id=slot id)`
  → `task-complete(task_id=**card id**)` → `task-approve(task_id=card id)` → closed
  ⚠ task 工具用 **card id**，不是 slot id（否则 "task ... not found or terminal"）
- 谁先 claim：coordinator（名字带 * 的 coder）可能会抢；点名分配需另设计

## 验收

```
python scripts/mg_acceptance.py            # → ACCEPTANCE_OK (8/8)
python scripts/mg_acceptance.py --full     # 再加 selftest_all
python scripts/mg.py compat                 # COMPAT_OK + WIRING_OK 4/4
python scripts/mg.py afterupgrade           # 升级后：onboard → compat → selftest_all
```

## S4（Kollab 会话 → 三库）— 已定时

- Windows 计划任务 **MemoryGate-KollabS4**：每 30 分钟跑
  `runtime/scripts/mg_kollab_s4.py`（= mg_kollab_ingest → mg_build l1 --source kollab → l2 → l3），幂等
- 手跑：`python scripts/mg_kollab_s4.py`
- 结果：kollab 52 sessions / 378 events → L1 251 → L2 候选 1 → review → propose 218 → memory 76
- memory 写入：`mg_cli.py propose notes/kollab-s4 "<text>" --source kollab-s4 --agent workbuddy` → `mg_cli.py approve <id> --by reviewer`

## 运维 / 坑

- Ollama 升级后看 `ollama ps`：PROCESSOR 应 100% GPU，回 CPU → 重启 ollama serve
- `python scripts/mg.py maintain` 会同步 TRACKED 到 harness-review + runtime（改脚本后跑）
- 模式切换会改 agent.json tools + hub.enabled（有 .bak-mode-*）；切换后跑 acceptance
- FTS integrity：`INSERT INTO event_fts(event_fts) VALUES('integrity-check')` → 1.8s（2026-12-20 OK）
- `--hub capture` 分页 cursor；`--web-ui` 127.0.0.1:8080（HTTP200）；`/hub feed` 需交互终端 → 用 capture
- hub_ask 不在本地 native 工具面（仅 ACP/relay）→ 本地用 hub-msg + task ledger 替代


## 补（2026-12-20 收口）

- web-ui 浏览器级验证：`chrome.exe --headless=new --disable-gpu --window-size=1440,900 --user-data-dir=<tmp> --screenshot=<png> http://127.0.0.1:8080/`（加 `--virtual-time-budget=8000` 等 JS）。截图看到 Coder/Reviewer、Welcome 向导。
- 真实任务消息里加一句「不要调用 memory.propose」→ 避免模型乱调（flaky）。
- hub_ask 仅 ACP bridge（`plugins/hub/acp_tools.py`）；本地用 hub-msg + task ledger。
