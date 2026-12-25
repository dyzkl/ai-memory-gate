# 升级后固定动作（POST-UPGRADE）

任何客户端升级（WorkBuddy / Harness / Marvis / LobsterAI / Kollab）后：

1. 一键：
   ```
   python scripts/mg.py afterupgrade
   ```
   = `mg.py onboard` → `mg.py compat` → `selftest_all.py`
   （也可以分步跑：onboard → compat → selftest_all）
2. 若失败：
   ```
   python scripts/install_mcp.py --client all --force
   ```
   重写 workbuddy/kollab 的 MCP 配置（harness/lobsterai 是 DSH patch，只检测）→ 再跑 afterupgrade。
3. 还不行 → 恢复 skill 目录（git 快照）：
   - 快照：`review_tmp/ai-memory-governance`（完整 TRACKED 快照，2026-12-20 实测 TRACKED 42 / missing 0 / diff 0）
   - 把它拷回 `C:\Users\dengy\.workbuddy\skills\memory-gate`，再 afterupgrade。
4. **数据永远不受影响**（在客户端目录外）：
   - `~/.ai-memory-gate/data/memory.db`
   - `~/.conv-db/conversation.db`
   - `~/.conv-db/knowledge.db`

## 现状（2026-12-20）
- WorkBuddy MCP command 已改成系统 Python 3.12（`C:\Users\dengy\AppData\Local\Programs\Python\Python312\python.exe`），
  和 harness / lobsterai / kollab 一样 → 不再依赖 WorkBuddy 自带 python 的版本路径。
- 四家 args 仍指向 WorkBuddy 的 skill 目录（结构性解耦待做）。
- 实测 workbuddy 配置改后 fresh stdio health.check：toolface comparison match ac57d726…。
