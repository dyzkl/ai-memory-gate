# LangGraph / LangChain 适配示例（2026-12-21）

记忆网关 = MCP stdio server（9 工具）。LangChain 官方 `langchain-mcp-adapters` 直接加载。

```python
# pip install langchain-mcp-adapters langgraph
from langchain_mcp_adapters.client import MultiServerMCPClient

client = MultiServerMCPClient({
    "memory-gate": {
        "command": "python",
        "args": [r"C:\Users\dengy\.workbuddy\skills\memory-gate\scripts\memory_gate_server.py"],
        "transport": "stdio",
        "env": {  # 与 WorkBuddy mcp.json 同一份 env（见 mg_mcp_snippets.py）
            **{
                "MEMORY_GATE_DATA_DIR": r"C:\Users\dengy\.ai-memory-gate\data",
                "MEMORY_GATE_TENANT": "default",
                "MEMORY_GATE_KEY_PATH": r"C:\Users\dengy\.secrets\mg-agent.seed",
                "MEMORY_GATE_POLICY": r"C:\Users\dengy\.ai-memory-gate\data\policy.json",
                "MEMORY_GATE_HYBRID": "1",
                "MEMORY_GATE_EMBED_CMD": "python C:/Users/dengy/.workbuddy/skills/memory-gate/scripts/embed_ollama.py",
                "MG_EMBED_MODEL": "bge-m3",
                "MG_OLLAMA_URL": "http://127.0.0.1:11434",
            }
        },
    }
})

tools = await client.get_tools()   # 9 tools: memory.search, memory.propose, ...
```

在 LangGraph 节点里用：

```python
from langchain_core.tools import tool

# 或者直接把 MCP 工具交给 create_react_agent
from langgraph.prebuilt import create_react_agent
agent = create_react_agent(llm, tools)
out = await agent.ainvoke({"messages": [("user", "查一下我们关于治理的记忆")]})
```

## 作为 LangGraph Store（可选）

写一个 ~100 行的 `BaseStore` 适配器：`search(ns, query) -> memory.search`，`put(ns, kv) -> memory.propose`（仍走审批）。
建议 key namespace 映射：`("memory", tenant)`；返回值带 `memory_id`。

## 验收

- `tools` 长度 == 9（initialize/tools/list 走 stdio）
- 调 memory.search 后 `injections` 表多一行，session=你的 run id
- 写操作（propose）只创建 proposal（pending），**不会直接生效**——必须 memory.approve。
