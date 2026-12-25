# 客户端新版本自检条（只读）

把下面对应段落粘贴给该智能体；它应只用自身 ai-memory-gate MCP 工具依次调用 memory.search（基线 / llm_expand / llm_synthesize / role），并检查 inputSchema 三参数。回报格式统一。

```
【memory-gate 新版本自检 · 只读，不要写任何记忆/配置】
你现在是 <AGENT>。请只用你的 ai-memory-gate MCP 工具（不要用 shell/文件系统），依次调用 memory.search：

1. 基线: {"query":"治理","session":"selfcheck-<AGENT>","agent":"<AGENT>","limit":2}
2. 加 llm_expand: 同上再加 "llm_expand": true
3. 加 llm_synthesize: 同上再加 "llm_synthesize": true
4. 加 role: 同上再加 "role": "Backend"
5. 若能查看 memory.search 的 inputSchema，确认 llm_expand、llm_synthesize、role 三个参数都在。

只回复下面几行，不要贴记忆内容：
AGENT=<AGENT>
BASELINE_RETURNED=<step1 returned>
LLM_EXPAND_KEY=<yes/no>
SYNTHESIS_FIELD=<yes/no>
ROLE_FILTER_KEY=<yes/no>
SCHEMA_HAS_NEW_PARAMS=<yes/no/unknown>
CALLER_AUTHENTICATED=<yes/no>
BUILD_ID=<build_id>
VERDICT=<NEW/OLD/TOOL_MISSING>
```

判定：4 项新痕迹至少 2 项（含 `build_id` 与 `instructions`）即 NEW；`CALLER_AUTHENTICATED=yes` 表示已经过 Kollab Hub 可信身份。
机器侧一键复验：`python scripts/mg_verify_clients.py`（期望 CLIENTS_NEW_OK）。
