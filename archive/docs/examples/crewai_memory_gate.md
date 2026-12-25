# CrewAI 适配示例（2026-12-21）

CrewAI agent 的 `BaseTool` 包一层，把 MCP `memory.search` 暴露成工具（多 agent 同一三库）。

```python
# pip install crewai langchain-mcp-adapters
from crewai.tools import BaseTool
from langchain_mcp_adapters.client import MultiServerMCPClient
import asyncio

_client = MultiServerMCPClient({
    "memory-gate": {
        "command": "python",
        "args": [r"C:\Users\dengy\.workbuddy\skills\memory-gate\scripts\memory_gate_server.py"],
        "transport": "stdio",
        # env 同 WorkBuddy mcp.json（可用 mg_mcp_snippets.py 生成）
    }
})

class MemorySearchTool(BaseTool):
    name: str = "memory_search"
    description: str = "在共享的三库记忆里检索（memory-gate）；query 必填，返回带 id 的命中。"

    def _run(self, query: str) -> str:
        async def _go():
            tools = await _client.get_tools()
            t = next(x for x in tools if x.name == "memory.search")
            return await t.ainvoke({"query": query, "limit": 3, "session": "crew-demo"})
        return str(asyncio.run(_go()))

# 两个 agent 都用同一个 MemorySearchTool → 共享同一三库
researcher = Agent(role="researcher", goal="...", tools=[MemorySearchTool()], ...)
writer = Agent(role="writer", goal="...", tools=[MemorySearchTool()], ...)

Crew(agents=[researcher, writer], tasks=[...], process=Process.sequential).kickoff()
```

## 要点

- CrewAI 自己的 `Memory`（crew 内共享）和我们的 memory-gate 可以并存：CrewAI 的 memory 用于当前 crew 的 working memory；memory-gate 是**跨 crew、跨 session、经审批**的长期三库。
- 读：`memory.search` → 记录 injection（可审计你的 agent 是否真的检索过）。
- 写：`memory.propose` → pending；必须 `memory.approve`（审批密钥只在审批者手上）。
- 验收：crew 的两个 agent 都调过 memory.search 后，injections 有两条同 query 的记录（session 可区分）。
