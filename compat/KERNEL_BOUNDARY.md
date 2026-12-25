# Kernel boundary · B5（2026-12-26，诚实状态）

## 目标

把「可嵌入的内核」界清楚：**一个 import + 六个动词**，并把「29k 行 → 3–5k 行」的瘦身作为下一步（未完成）。

## 已交付（B5 v0.1）

- `scripts/mg_kernel.py` —— 可嵌入 facade：

```python
from mg_kernel import Kernel
k = Kernel()
k.status()                       # {"live_memories":373,"approvals":181,"erasures":7}
k.search("记忆", limit=3)        # -> memory.search result dict (MCP stdio 代理)
k.propose("notes/x", "text", source="sdk")
k.approve(proposal_id)
k.why(memory_id)                 # B2 evidence graph
k.verify_passport(path)          # B1 offline verify -> {"ok":bool,"output":...}
```

- `python scripts/mg_kernel.py demo` 实测：KERNEL_STATUS / KERNEL_SEARCH returned=1 / KERNEL_WHY /
  KERNEL_PASSPORT ok=True / KERNEL_DEMO_OK。

## 行数实况（诚实）

| 范围 | 行数 |
|---|---:|
| `scripts/**/*.py` 全部 | **33,936** |
| 下面列的「内核文件」合计 | **19,204** |
| 其中 `memory_gate_server.py` | 12,821 |
| `verify_offline.py` | 1,492 |
| `mg_search.py` 897 · `mg_write_gate.py` 619 · `mg_http.py` 490 · `mg.py` 735 等 | … |

→ **B5 没有也不应该说「已经瘦到 3–5k」**：本轮交付的是「内核边界定义 + 可嵌入 facade」。
真正的抽核（把 server 拆成 core + extensions）需要单独一轮（建议 R9），因为 `memory_gate_server.py`
12.8k 行里嵌着审批/字段 vault/双时态/role 等大量逻辑，不能机械搬。

## 内核边界（candidate）

**Core（应当保留在 kernel）**: `memory_gate_server.py` 的 Gate（propose/approve/verify）·
`mg_write_gate.py` · `mg_search.py`（状态/role）· `mg_admin.py` · `ed25519_mini.py` ·
`verify_offline.py` · `chain_payloads.py` · `mg_http.py` · `mg_mcp_launcher.py` ·
`mg_passport.py` · `mg_evidence_graph.py` · `mg_replog.py` · `mg_kernel.py`

**Extras（可以移出/按需加载）**: `mg_evolve.py`、`mg_conformance.py`、`mg_middleware.py`、
`mg_eval_*.py`、`mg_ops/*`、`plugins/**`、`evals/**`。

## 后续（R9 建议）

1. 把 `memory_gate_server.py` 拆为 `kernel/`（gate + search + admin）与 `extensions/`（vault/eval/plugin）；
2. 目标 `kernel/` ≤ 5k 行、仅依赖 stdlib + sqlite；
3. 发布 `memory_gate_core` 到 PyPI；
4. 继续保留 `python scripts/mg_kernel.py demo` 为「单命令试用」入口。
